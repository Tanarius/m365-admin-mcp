"""Tests for the Graph backend, using a fake network. No Microsoft account needed.

httpx.MockTransport lets us answer each request ourselves, so we can replay
exactly what Graph sends back for errors and paging.
"""

import base64
import json
import logging
from datetime import datetime, timezone

import httpx
import pytest

import config
import server
from graph_backend import GraphBackend, GraphError

TENANT = "11111111-1111-1111-1111-111111111111"
OTHER_TENANT = "22222222-2222-2222-2222-222222222222"


def fake_token(tenant_id: str, roles: list[str] | None = None) -> str:
    """Build a token-shaped string whose middle part says which tenant issued it,
    and, if given, which application permissions it carries."""
    claims = {"tid": tenant_id}
    if roles is not None:
        claims["roles"] = roles
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"header.{payload}.signature"


def make_backend(handler, token_tenant: str = TENANT, roles: list[str] | None = None, sleep=None) -> GraphBackend:
    """Create a GraphBackend wired to a fake network, a fake token, and a sleep that never waits."""
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return GraphBackend(http_client=client, get_token=lambda: fake_token(token_tenant, roles),
                        sleep=sleep or (lambda seconds: None))


@pytest.fixture(autouse=True)
def graph_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MODE", "graph")  # match the injected backend, whatever .env says
    monkeypatch.setattr(config, "TENANT_ID", TENANT)
    monkeypatch.setattr(config, "AUDIT_LOG_PATH", tmp_path / "audit.log")


def page(rows, next_link=None):
    body = {"value": rows}
    if next_link:
        body["@odata.nextLink"] = next_link
    return httpx.Response(200, json=body)


# ---- tenant lock ----

def test_tenant_lock_refuses_wrong_tenant():
    with pytest.raises(GraphError, match="Tenant lock"):
        make_backend(lambda request: page([]), token_tenant=OTHER_TENANT)


def test_empty_tenant_id_points_at_the_env_file(monkeypatch):
    monkeypatch.setattr(config, "TENANT_ID", "")
    with pytest.raises(GraphError, match=r"exactly \.env .*not \.env\.example"):
        make_backend(lambda request: page([]))


def test_startup_message_names_the_mode(monkeypatch):
    monkeypatch.setattr(config, "MODE", "graph")
    assert "mode=graph" in server.startup_message() and TENANT in server.startup_message()
    monkeypatch.setattr(config, "MODE", "mock")
    assert "mode=mock" in server.startup_message()


def test_tenant_id_must_be_a_guid(monkeypatch):
    monkeypatch.setattr(config, "TENANT_ID", "contoso.onmicrosoft.com")
    with pytest.raises(GraphError, match="GUID"):
        make_backend(lambda request: page([]))


# ---- read-only permission guard ----

def test_token_with_only_allowed_roles_starts():
    make_backend(lambda request: page([]), roles=["User.Read.All", "AuditLog.Read.All", "Policy.Read.All"])


def test_token_with_a_write_permission_is_refused():
    with pytest.raises(GraphError, match="User.ReadWrite.All.*does not allow"):
        make_backend(lambda request: page([]), roles=["User.Read.All", "User.ReadWrite.All"])


def test_token_with_no_roles_claim_starts():
    # A fresh app registration with no admin consent yet. It starts, and each
    # call later fails with the normal 403 message naming the missing permission.
    server._backend = make_backend(lambda request: httpx.Response(403, json={}), roles=None)
    assert "Organization.Read.All" in server.license_summary()["error"]


# ---- requests ----

def test_every_request_is_a_get_with_a_bearer_token():
    seen = []

    def handler(request):
        seen.append(request)
        return page([])

    backend = make_backend(handler)
    backend.subscribed_skus()
    backend.users_without_mfa()
    assert all(request.method == "GET" for request in seen)
    assert all(request.headers["Authorization"].startswith("Bearer ") for request in seen)
    assert seen[1].url.params["$filter"] == "isMfaRegistered eq false"


def test_get_user_combines_three_calls_and_keeps_only_groups():
    def handler(request):
        path = request.url.path
        if path.endswith("/transitiveMemberOf"):
            return page([
                {"@odata.type": "#microsoft.graph.group", "displayName": "Help Desk"},
                {"@odata.type": "#microsoft.graph.directoryRole", "displayName": "Global Reader"},
            ])
        if path.endswith("/licenseDetails"):
            return page([{"skuPartNumber": "SPE_E3"}])
        return httpx.Response(200, json={"id": "abc", "displayName": "Ben Carter", "userPrincipalName": "ben@contoso.com",
                                         "accountEnabled": True, "jobTitle": "Tech", "department": "IT"})

    server._backend = make_backend(handler)
    user = server.get_user(upn="ben@contoso.com")["user"]
    assert user["groups"] == ["Help Desk"] and user["adminRoles"] == ["Global Reader"] and user["membershipsComplete"]
    assert user["licenses"] == ["SPE_E3"]
    assert "id" not in user


def one_person(memberships=None, next_page=None, registration=None, rules=None, rules_status=200, enabled=True):
    """One user, answered the way Graph would."""
    def handler(request):
        path = request.url.path
        if "page2" in str(request.url):
            return page(next_page)
        if path.endswith("/transitiveMemberOf"):
            assert not request.url.params  # query options there need a special header
            return page(memberships or [], "https://graph.microsoft.com/v1.0/users/abc/transitiveMemberOf?page2" if next_page else None)
        if path.endswith("/licenseDetails"):
            return page([])
        if "/userRegistrationDetails/" in path:
            return httpx.Response(200, json=registration) if registration else httpx.Response(404, json={})
        if path.endswith("/messageRules"):
            return httpx.Response(rules_status, json={"value": rules or []})
        if path.endswith("/organization"):
            return page([{"verifiedDomains": [{"name": "contoso.com"}]}])
        return httpx.Response(200, json={"id": "abc", "displayName": "Ben", "userPrincipalName": "ben@contoso.com", "accountEnabled": enabled})
    server._backend = make_backend(handler)


def test_an_admin_role_on_the_second_page_is_not_missed():
    groups = [{"@odata.type": "#microsoft.graph.group", "displayName": f"Group {n}"} for n in range(100)]
    one_person(groups, next_page=[{"@odata.type": "#microsoft.graph.directoryRole", "displayName": "Global Administrator"}])
    user = server.get_user(upn="ben@contoso.com")["user"]
    assert len(user["groups"]) == 100 and user["adminRoles"] == ["Global Administrator"] and user["membershipsComplete"]


def test_too_many_memberships_says_so(monkeypatch):
    monkeypatch.setattr(config, "MAX_SCAN", 5)
    one_person([{"@odata.type": "#microsoft.graph.group", "displayName": f"Group {n}"} for n in range(9)])
    assert server.get_user(upn="ben@contoso.com")["user"]["membershipsComplete"] is False


OUTSIDE = {"displayName": "x", "isEnabled": True, "actions": {"forwardTo": [{"emailAddress": {"address": "me@gmail.com"}}]}}


def test_a_blocked_persons_forwarding_is_still_found_and_their_mfa_is_unknown():
    one_person(rules=[OUTSIDE], enabled=False)
    found = server.user_security_check(upn="ben@contoso.com")
    assert found["externalForwarding"][0]["externalRecipients"] == ["me@gmail.com"] and found["isMfaRegistered"] is None and found["note"]


def test_rules_that_could_not_be_read_are_not_no_rules():
    one_person(registration={"id": "abc", "isMfaRegistered": False}, rules_status=403)
    found = server.user_security_check(upn="ben@contoso.com")
    assert found["externalForwarding"] is None and found["isMfaRegistered"] is False
    assert [part["check"] for part in found["couldNotCheck"]] == ["forwarding"]


def test_mfa_is_read_however_microsoft_wraps_it():
    one_person(registration={"value": {"id": "abc", "isMfaRegistered": False}})
    assert server.user_security_check(upn="ben@contoso.com")["isMfaRegistered"] is False


def test_no_mailbox_means_no_rules():
    one_person(registration={"id": "abc", "isMfaRegistered": True}, rules_status=404)
    found = server.user_security_check(upn="ben@contoso.com")
    assert found["externalForwarding"] == [] and found["isMfaRegistered"] is True and not found["couldNotCheck"]


def test_the_token_is_never_sent_to_another_site():
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return page([{"skuPartNumber": "A"}], "https://graph.microsoft.com.evil.example/next")
    with pytest.raises(GraphError, match="another site"):
        make_backend(handler).subscribed_skus()
    assert seen == ["graph.microsoft.com"]


def test_an_app_holding_an_admin_role_is_refused():
    def token(wids):
        payload = base64.urlsafe_b64encode(json.dumps({"tid": TENANT, "roles": ["User.Read.All"], "wids": wids}).encode()).decode().rstrip("=")
        return f"h.{payload}.s"
    client = httpx.Client(transport=httpx.MockTransport(lambda request: page([])))
    GraphBackend(http_client=client, get_token=lambda: token(["0997a1d0-0d1d-4acb-b408-d5ca73121e90"]))  # an ordinary ID
    with pytest.raises(GraphError, match="Global Administrator"):
        GraphBackend(http_client=client, get_token=lambda: token([config.GLOBAL_ADMIN_TEMPLATE_ID]))


def test_get_user_404_means_not_found():
    server._backend = make_backend(lambda request: httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound"}}))
    assert server.get_user(upn="nobody@contoso.com")["found"] is False


# ---- error handling ----

def test_403_names_the_missing_permission():
    server._backend = make_backend(lambda request: httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied"}}))
    error = server.license_summary()["error"]
    assert "403" in error and "Organization.Read.All" in error


def test_premium_license_error_explains_p1():
    body = {"error": {"code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
                      "message": "Neither tenant is B2C or tenant doesn't have premium license"}}
    server._backend = make_backend(lambda request: httpx.Response(403, json=body))
    assert "Entra ID P1" in server.list_users_without_mfa()["error"]
    assert "Entra ID P1" in server.find_inactive_users()["error"]


# ---- throttling (429) ----

def test_429_then_200_waits_and_returns_the_200():
    waits = []
    responses = iter([httpx.Response(429, headers={"Retry-After": "7"}),
                      page([{"skuPartNumber": "SPE_E3", "prepaidUnits": {"enabled": 10}, "consumedUnits": 6}])])
    server._backend = make_backend(lambda request: next(responses), sleep=waits.append)
    result = server.license_summary()
    assert waits == [7]
    assert result["results"][0]["available"] == 4


def test_two_429s_raise_the_throttling_message():
    waits = []
    server._backend = make_backend(lambda request: httpx.Response(429), sleep=waits.append)
    assert "429" in server.license_summary()["error"]
    assert waits == [5]  # no Retry-After header, so the default; and only one retry


def test_retry_after_is_capped_at_30_seconds():
    waits = []
    responses = iter([httpx.Response(429, headers={"Retry-After": "600"}), page([])])
    server._backend = make_backend(lambda request: next(responses), sleep=waits.append)
    server.license_summary()
    assert waits == [30]


# ---- Conditional Access ----

def test_conditional_access_through_graph():
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.path.endswith("/identitySecurityDefaultsEnforcementPolicy"):
            return httpx.Response(200, json={"isEnabled": False})
        return page([{"displayName": "MFA", "state": "enabled",
                      "conditions": {"users": {"includeUsers": ["All"], "excludeUsers": ["x"]},
                                     "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"]},
                      "grantControls": {"builtInControls": ["mfa"]}}])

    server._backend = make_backend(handler)
    result = server.conditional_access_summary()
    assert result["mfaRequiredForAllUsers"] is True and result["securityDefaultsEnabled"] is False
    paths = [request.url.path for request in seen]
    assert any(path.endswith("/identity/conditionalAccess/policies") for path in paths)
    assert any(path.endswith("/policies/identitySecurityDefaultsEnforcementPolicy") for path in paths)
    assert all(request.method == "GET" for request in seen)


def test_conditional_access_403_names_policy_read_all():
    server._backend = make_backend(lambda request: httpx.Response(403, json={"error": {"code": "AccessDenied"}}))
    assert "Policy.Read.All" in server.conditional_access_summary()["error"]


# ---- risky app consents ----

def test_risky_consents_through_graph_look_up_each_app_once():
    seen = []
    microsoft = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"

    def handler(request):
        seen.append(request)
        path = request.url.path
        if path.endswith("/oauth2PermissionGrants"):
            # Like the live test tenant: our fake app plus a Microsoft first-party grant.
            return page([
                {"clientId": "fake", "consentType": "AllPrincipals", "scope": "Mail.ReadWrite User.Read"},
                {"clientId": "fake", "consentType": "Principal", "principalId": "u1", "scope": "Mail.Read"},
                {"clientId": "ms", "consentType": "AllPrincipals", "scope": "user_impersonation Mail.Read"},
                {"clientId": "harmless", "consentType": "AllPrincipals", "scope": "User.Read"},
            ])
        if path.endswith("/servicePrincipals/fake"):
            return httpx.Response(200, json={"displayName": "Fake Mail Reader", "appOwnerOrganizationId": TENANT,
                                             "verifiedPublisher": {"displayName": None}})
        if path.endswith("/servicePrincipals/ms"):
            return httpx.Response(200, json={"displayName": "Microsoft App", "appOwnerOrganizationId": microsoft})
        return httpx.Response(500)

    server._backend = make_backend(handler)
    result = server.list_risky_app_consents()
    assert [row["appName"] for row in result["results"]] == ["Fake Mail Reader"]
    assert result["results"][0]["consentScope"] == "whole organization"
    lookups = [request for request in seen if "/servicePrincipals/" in request.url.path]
    assert len(lookups) == 2  # fake once (not twice), ms once, harmless never
    assert lookups[0].url.params["$select"] == "displayName,appOwnerOrganizationId,verifiedPublisher"
    assert all(request.method == "GET" for request in seen)


# ---- device risks ----

def test_device_risks_through_graph_selects_fields_and_ignores_fractional_seconds():
    seen = []

    def handler(request):
        seen.append(request)
        return page([{"deviceName": "OLD", "complianceState": "compliant", "lastSyncDateTime": "2020-01-01T00:00:00.1234567Z"},
                     {"deviceName": "NEW", "complianceState": "compliant", "lastSyncDateTime": "2999-01-01T00:00:00Z"}])

    server._backend = make_backend(handler)
    result = server.find_device_risks(days=30)
    assert [row["deviceName"] for row in result["results"]] == ["OLD"]
    assert seen[0].url.path.endswith("/deviceManagement/managedDevices")
    assert "serialNumber" not in seen[0].url.params["$select"]
    assert all(request.method == "GET" for request in seen)


INTUNE_NOT_READY = {"error": {"code": "BadRequest", "message": "Request not applicable to target tenant."}}


def test_device_risks_before_intune_is_set_up_says_so():
    # The exact response the live test tenant sent while Intune was still being set up.
    server._backend = make_backend(lambda request: httpx.Response(400, json=INTUNE_NOT_READY))
    error = server.find_device_risks()["error"]
    assert error.startswith("Intune isn't set up in this tenant yet.")
    assert "licensed" not in error  # it must not claim the license is missing


def test_health_report_device_check_unavailable_before_intune_is_set_up():
    def handler(request):
        if request.url.path.endswith("/deviceManagement/managedDevices"):
            return httpx.Response(400, json=INTUNE_NOT_READY)
        return page([])

    server._backend = make_backend(handler)
    rows = {row["check"]: row for row in server.tenant_health_report()["results"]}
    assert rows["Device risks (30 days)"]["status"] == "unavailable"
    assert rows["Device risks (30 days)"]["finding"].startswith("Intune isn't set up in this tenant yet.")


# ---- health report ----

def test_health_report_survives_every_check_failing():
    # A fresh app registration with no consent: every call is refused.
    server._backend = make_backend(lambda request: httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied"}}))
    result = server.tenant_health_report()
    assert result["count"] == 8
    assert {row["status"] for row in result["results"]} == {"unavailable"}
    assert all("403" in row["finding"] for row in result["results"])
    assert result["summary"] == "0 warnings, 8 unavailable, 0 ok."


# ---- MFA report lag (seen live in a new test tenant) ----

def test_empty_mfa_report_in_a_new_tenant_says_incomplete():
    def handler(request):
        if request.url.path.endswith("/users"):
            return page([{"id": "carol", "userPrincipalName": "carol@contoso.com", "displayName": "Carol"},
                         {"id": "bob", "userPrincipalName": "bob@contoso.com", "displayName": "Bob"}])
        return page([])  # the registration report hasn't filled in yet

    server._backend = make_backend(handler)
    result = server.list_users_without_mfa()
    assert result["count"] == 0
    assert result["reportIncomplete"] is True
    assert "missing 2 of 2" in result["note"]
    entry = json.loads(config.AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines()[-1])
    assert entry["mode"] == "graph" and entry["reportIncomplete"] is True and entry["row_count"] == 0


# ---- paging and the row cap ----

def test_paging_follows_next_link_and_stops_at_the_cap(monkeypatch):
    monkeypatch.setattr(config, "MAX_ROWS", 3)
    calls = []

    def handler(request):
        if request.url.params.get("$filter") != "isMfaRegistered eq false" and "next-page" not in str(request.url):
            return page([])  # the report-gap check's users and full report: empty here
        calls.append(str(request.url))
        number = len(calls)
        rows = [{"userPrincipalName": f"user{number}{letter}@contoso.com", "userDisplayName": "X",
                 "methodsRegistered": [], "isAdmin": False} for letter in "ab"]
        return page(rows, next_link=f"https://graph.microsoft.com/v1.0/next-page-{number}")

    server._backend = make_backend(handler)
    result = server.list_users_without_mfa()
    assert len(calls) == 2  # 2 pages give 4 rows, one past the cap, so page 3 is never fetched
    assert calls[1].endswith("/next-page-1")
    assert result["count"] == 3 and result["truncated"] is True
    assert set(result["results"][0]) == {"userPrincipalName", "userDisplayName", "methodsRegistered"}


# ---- full scans (_get_all) ----

def paged_handler(pages):
    """Serve `pages` (lists of rows) one after another, each linking to the next."""
    def handler(request):
        number = 0 if "next-page" not in str(request.url) else int(str(request.url).rsplit("-", 1)[1])
        next_link = f"https://graph.microsoft.com/v1.0/next-page-{number + 1}" if number + 1 < len(pages) else None
        return page(pages[number], next_link=next_link)
    return handler


def test_get_all_reads_every_page_when_under_the_limit():
    backend = make_backend(paged_handler([[{"n": 1}, {"n": 2}], [{"n": 3}], [{"n": 4}]]))
    rows, complete = backend._get_all("/users", None, "User.Read.All")
    assert [row["n"] for row in rows] == [1, 2, 3, 4]
    assert complete is True


def test_get_all_stops_at_max_scan_and_says_incomplete(monkeypatch):
    monkeypatch.setattr(config, "MAX_SCAN", 3)
    calls = []
    handler = paged_handler([[{"n": 1}, {"n": 2}], [{"n": 3}, {"n": 4}], [{"n": 5}]])
    backend = make_backend(lambda request: calls.append(request) or handler(request))
    rows, complete = backend._get_all("/users", None, "User.Read.All")
    assert len(rows) == 3 and complete is False
    assert len(calls) == 2  # page 3 is never fetched


def test_get_all_exactly_at_the_limit_is_complete(monkeypatch):
    monkeypatch.setattr(config, "MAX_SCAN", 3)
    backend = make_backend(paged_handler([[{"n": 1}, {"n": 2}], [{"n": 3}]]))
    rows, complete = backend._get_all("/users", None, "User.Read.All")
    assert len(rows) == 3 and complete is True


# ---- external forwarding ----

def test_forwarding_through_graph_uses_gets_and_skips_mailbox_404s():
    seen = []

    def handler(request):
        seen.append(request)
        path = request.url.path
        if path.endswith("/organization"):
            return page([{"verifiedDomains": [{"name": "contoso.com"}]}])
        if path.endswith("/users"):
            return page([{"id": "u1", "userPrincipalName": "a@contoso.com", "displayName": "A"},
                         {"id": "u2", "userPrincipalName": "b@contoso.com", "displayName": "B"}])
        if "/users/u1/" in path:
            return page([{"displayName": "Out", "isEnabled": True,
                          "actions": {"redirectTo": [{"emailAddress": {"address": "x@gmail.com"}}]}}])
        return httpx.Response(404, json={"error": {"code": "MailboxNotEnabledForRESTAPI"}})

    server._backend = make_backend(handler)
    result = server.list_external_forwarding_rules()
    assert [row["userPrincipalName"] for row in result["results"]] == ["a@contoso.com"]
    assert result["scanComplete"] is True
    assert all(request.method == "GET" for request in seen)
    users_call = next(request for request in seen if request.url.path.endswith("/users"))
    assert users_call.url.params["$filter"] == "accountEnabled eq true"
    assert any(request.url.path.endswith("/users/u1/mailFolders/inbox/messageRules") for request in seen)


# ---- privileged users ----

def test_privileged_users_through_graph_reads_members_per_role():
    seen = []
    global_admin = "62e90394-69f5-4237-9190-012177145e10"

    def handler(request):
        seen.append(request)
        path = request.url.path
        if path.endswith("/directoryRoles"):
            return page([{"id": "r1", "displayName": "Global Administrator", "roleTemplateId": global_admin}])
        if path.endswith("/directoryRoles/r1/members"):
            return page([{"@odata.type": "#microsoft.graph.user", "id": "u1",
                          "userPrincipalName": "a@contoso.com", "displayName": "A"}])
        if path.endswith("/userRegistrationDetails"):
            return page([{"id": "u1", "isMfaRegistered": False}])
        return httpx.Response(500)

    server._backend = make_backend(handler)
    result = server.list_privileged_users()
    assert result["results"][0]["isMfaRegistered"] is False
    assert result["globalAdminCount"] == 1
    assert all(request.method == "GET" for request in seen)
    report_call = next(request for request in seen if request.url.path.endswith("/userRegistrationDetails"))
    assert report_call.url.params["$filter"] == "isAdmin eq true"
    assert not any("$expand" in request.url.params for request in seen)


def test_privileged_users_without_p1_says_so():
    body = {"error": {"code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
                      "message": "Neither tenant is B2C or tenant doesn't have premium license"}}

    def handler(request):
        if request.url.path.endswith("/userRegistrationDetails"):
            return httpx.Response(403, json=body)
        return page([])

    server._backend = make_backend(handler)
    assert "Entra ID P1" in server.list_privileged_users()["error"]


# ---- licensed disabled users ----

def test_licensed_disabled_users_shows_an_unknown_sku_as_its_raw_id():
    known, unknown = "05e9a617-0261-4cee-bb44-138d3ef5d965", "99999999-9999-9999-9999-999999999999"
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.path.endswith("/subscribedSkus"):
            return page([{"skuId": known, "skuPartNumber": "SPE_E3", "prepaidUnits": {"enabled": 1}, "consumedUnits": 1}])
        return page([{"displayName": "Old", "userPrincipalName": "old@contoso.com",
                      "assignedLicenses": [{"skuId": known, "disabledPlans": []},
                                           {"skuId": unknown, "disabledPlans": []}]}])

    server._backend = make_backend(handler)
    result = server.find_licensed_disabled_users()
    assert result["results"][0]["licenses"] == ["SPE_E3", unknown]
    assert result["licensesHeld"] == 2
    users_call = next(request for request in seen if request.url.path.endswith("/users"))
    assert users_call.url.params["$filter"] == "accountEnabled eq false"
    assert all(request.method == "GET" for request in seen)


def test_inactive_users_flattens_sign_in_activity():
    rows = [{"displayName": "Dev Patel", "userPrincipalName": "dev@contoso.com", "id": "x",
             "signInActivity": {"lastSignInDateTime": "2026-01-01T00:00:00Z", "lastSignInRequestId": "secret-ish"}}]
    server._backend = make_backend(lambda request: page(rows))
    result = server.find_inactive_users(days=90)
    assert result["results"] == [{"displayName": "Dev Patel", "userPrincipalName": "dev@contoso.com",
                                  "lastSignInDateTime": "2026-01-01T00:00:00Z"}]


# ---- sign-ins, mailbox usage and service health ----

USER = {"id": "abc", "displayName": "Ben", "userPrincipalName": "ben@contoso.com", "accountEnabled": True}
TODAY = datetime.now(timezone.utc).date().isoformat()
USAGE_CSV = (
    "\ufeffReport Refresh Date,User Principal Name,Is Deleted,Storage Used (Byte),Issue Warning Quota (Byte),"
    "Prohibit Send Quota (Byte),Prohibit Send/Receive Quota (Byte)\n"
    f"{TODAY},Ben@contoso.com,False,107374182400,105226698752,106300440576,107374182400\n"
)


def user_or(path_part, answer):
    """Answer user lookups normally, and `path_part` with `answer(request)`."""
    def handler(request):
        if path_part in request.url.path:
            return answer(request)
        if request.url.path.endswith(("/transitiveMemberOf", "/licenseDetails")):
            return page([])
        return httpx.Response(200, json=USER)
    return handler


def test_sign_ins_are_filtered_by_user_and_date():
    seen = []

    def answer(request):
        seen.append(request.url.params["$filter"])
        return page([{"createdDateTime": "2026-12-20T10:00:00Z", "appDisplayName": "OfficeHome", "ipAddress": "203.0.113.7",
                      "status": {"errorCode": 50053, "failureReason": "Locked"}}])

    server._backend = make_backend(user_or("/auditLogs/signIns", answer))
    result = server.recent_sign_ins(upn="ben@contoso.com")
    assert seen[0].startswith("userId eq 'abc' and createdDateTime ge ")
    assert result["lastResult"] == "failed" and "203.0.113.7" not in json.dumps(result)


def test_sign_ins_without_p1_say_so():
    server._backend = make_backend(user_or("/auditLogs/signIns", lambda request: httpx.Response(
        403, json={"error": {"code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant"}})))
    assert "P1" in server.recent_sign_ins(upn="ben@contoso.com")["error"]


def usage_handler(location="https://reports.office.com/data/download/x"):
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.host == "reports.office.com":
            return httpx.Response(200, content=USAGE_CSV.encode("utf-8"))
        if "getMailboxUsageDetail" in request.url.path:
            return httpx.Response(302, headers={"Location": location})
        if request.url.path.endswith("/mailboxSettings"):
            return httpx.Response(200, json={"userPurpose": "user"})
        if request.url.path.endswith(("/transitiveMemberOf", "/licenseDetails")):
            return page([])
        return httpx.Response(200, json=USER)

    return handler, seen


def test_mailbox_report_is_downloaded_without_sending_the_token():
    handler, seen = usage_handler()
    server._backend = make_backend(handler)
    result = server.mailbox_status(upn="ben@contoso.com")
    assert result["state"] == "cannotSendOrReceive" and result["usedGB"] == 100.0
    assert "Authorization" not in seen[-1].headers and all(request.method == "GET" for request in seen)


def test_mailbox_report_link_must_be_https():
    handler, _ = usage_handler("http://reports.office.com/data/download/x")
    server._backend = make_backend(handler)
    assert "isn't https" in server.mailbox_status(upn="ben@contoso.com")["error"]


def test_no_mailbox_from_graph_404():
    server._backend = make_backend(user_or("/mailboxSettings", lambda request: httpx.Response(404, json={})))
    assert server.mailbox_status(upn="ben@contoso.com")["hasMailbox"] is False


def test_service_health_asks_for_issues_and_names_its_permission():
    seen = []

    def handler(request):
        seen.append(request)
        return page([{"service": "Exchange Online", "status": "serviceInterruption", "issues": []}])

    server._backend = make_backend(handler)
    assert server.service_health()["results"][0]["service"] == "Exchange Online"
    assert seen[-1].url.params["$expand"] == "issues"
    server._backend = make_backend(lambda request: httpx.Response(403, json={}))
    assert "ServiceHealth.Read.All" in server.service_health()["error"]


def test_the_new_read_permissions_are_allowed():
    make_backend(lambda request: page([]), roles=["Reports.Read.All", "ServiceHealth.Read.All"])


@pytest.mark.parametrize("upn", ["ben@contoso.com/manager", "x@y/../../organization", "ben@contoso.com?$select=id", "a b@c.com"])
def test_an_address_cannot_reach_another_graph_path(upn):
    seen = []
    server._backend = make_backend(lambda request: seen.append(request) or page([]))
    for tool in (server.get_user, server.recent_sign_ins, server.mailbox_status):
        assert "not a UPN" in tool(upn=upn)["error"]
    assert seen == []


def test_graph_error_details_are_not_passed_on():
    server._backend = make_backend(lambda request: httpx.Response(
        500, json={"error": {"code": "UnknownError", "message": "Failed for 203.0.113.7, +1 555 0100"}}))
    error = server.service_health()["error"]
    assert "UnknownError" in error and "203.0.113.7" not in error and "555" not in error


def test_the_report_link_is_not_logged(caplog):
    handler, _ = usage_handler("https://reports.office.com/x?sig=SECRET")
    server._backend = make_backend(handler)
    with caplog.at_level(logging.INFO):
        server.mailbox_status(upn="ben@contoso.com")
    assert "SECRET" not in caplog.text


def test_newest_sign_in_decides_even_if_graph_sends_them_out_of_order():
    rows = [{"createdDateTime": "2026-12-20T08:00:00Z", "status": {"errorCode": 0}},
            {"createdDateTime": "2026-12-20T10:00:00Z", "status": {"errorCode": 50053}}]
    server._backend = make_backend(user_or("/auditLogs/signIns", lambda request: page(rows)))
    assert server.recent_sign_ins(upn="ben@contoso.com")["lastResult"] == "failed"


def test_an_unexpected_redirect_is_explained():
    server._backend = make_backend(lambda request: httpx.Response(302, headers={"Location": "https://x.example"}))
    assert "unexpected redirect" in server.service_health()["error"]
