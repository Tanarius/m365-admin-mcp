"""Tests for every tool and the guardrails, all against the mock backend.

Run with: uv run pytest
"""

import json
from datetime import datetime, timezone

import pytest

import config
import server
from mock_backend import MockBackend

FROZEN_NOW = datetime(2026, 11, 16, 12, 0, 0, tzinfo=timezone.utc)
FORBIDDEN = ["mobilePhone", "streetAddress", "+1 555", "Main St", "conditions", "subjectContains", "billing@",
             "description", "Can manage all aspects", "disabledPlans", "skuId",
             "createdDateTime", "sessionControls", "signInFrequency", "group-pilot",
             "principalId", "expiryTime", "homepage", "appId", "offline_access",
             "serialNumber", "imei", "SN-", "lastSyncDaysAgo",
             "ipAddress", "203.0.113", "location", "Austin", "Item Count", "impactDescription", "timeZone"]


@pytest.fixture(autouse=True)
def mock_tenant(tmp_path, monkeypatch):
    """Give every test a fresh mock backend, a frozen clock, and its own audit log."""
    monkeypatch.setattr(config, "MODE", "mock")  # match the injected backend, whatever .env says
    monkeypatch.setattr(config, "AUDIT_LOG_PATH", tmp_path / "audit.log")
    monkeypatch.setattr(server, "_backend", MockBackend(now=FROZEN_NOW))
    return tmp_path / "audit.log"


def read_audit(path):
    """Load the audit log as a list of dicts, one per line."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---- get_user ----

def test_get_user_returns_profile_groups_and_licenses():
    result = server.get_user(upn="ben.carter@contoso.com")
    assert result["found"] is True
    assert result["user"] == {
        "displayName": "Ben Carter",
        "userPrincipalName": "ben.carter@contoso.com",
        "accountEnabled": True,
        "jobTitle": "Help Desk Technician",
        "department": "IT",
        "groups": ["Help Desk", "All Staff"],
        "adminRoles": ["Exchange Administrator"],
        "membershipsComplete": True,
        "licenses": ["SPE_E3", "FLOW_FREE"],
    }


def test_security_check_reads_a_blocked_account_the_tenant_scan_skips():
    frank = "frank.osei@contoso.com"
    assert frank not in {row["userPrincipalName"] for row in server.list_external_forwarding_rules()["results"]}
    found = server.user_security_check(upn=frank)
    assert found["accountEnabled"] is False and found["externalForwarding"] and found["isMfaRegistered"] is None


def test_security_check_on_an_ordinary_person():
    found = server.user_security_check(upn="ava.nguyen@contoso.com")
    assert found["externalForwarding"] == [] and found["isMfaRegistered"] is True and "note" not in found


def test_security_check_says_not_found_and_never_nothing_wrong():
    assert server.user_security_check(upn="nobody@contoso.com")["found"] is False


def test_get_user_is_case_insensitive():
    assert server.get_user(upn="AVA.NGUYEN@contoso.com")["user"]["displayName"] == "Ava Nguyen"


def test_get_user_not_found():
    result = server.get_user(upn="nobody@contoso.com")
    assert result["found"] is False


def test_get_user_rejects_non_upn():
    assert "not a UPN" in server.get_user(upn="ben")["error"]


# ---- license_summary ----

def test_license_summary_counts_available():
    result = server.license_summary()
    by_sku = {row["skuPartNumber"]: row for row in result["results"]}
    assert result["count"] == 3
    assert by_sku["SPE_E3"] == {"skuPartNumber": "SPE_E3", "enabled": 10, "consumed": 6, "available": 4}
    assert by_sku["SPB"]["available"] == 2


# ---- list_users_without_mfa ----

def test_list_users_without_mfa():
    result = server.list_users_without_mfa()
    upns = {row["userPrincipalName"] for row in result["results"]}
    assert upns == {"carla.diaz@contoso.com", "dev.patel@contoso.com", "ivy.chen@contoso.com"}
    assert result["truncated"] is False


# ---- find_inactive_users ----

def test_find_inactive_users_default_90_days():
    result = server.find_inactive_users()
    upns = {row["userPrincipalName"] for row in result["results"]}
    # 120, 400 and 200 days ago. Ivy never signed in, so she is not listed.
    assert upns == {"dev.patel@contoso.com", "frank.osei@contoso.com", "grace.kim@contoso.com"}


def test_find_inactive_users_custom_days():
    result = server.find_inactive_users(days=365)
    assert [row["userPrincipalName"] for row in result["results"]] == ["frank.osei@contoso.com"]
    assert result["results"][0]["lastSignInDateTime"] == "2025-10-12T12:00:00Z"


def test_find_inactive_users_rejects_bad_days():
    assert "days must be" in server.find_inactive_users(days=0)["error"]


def test_mfa_report_complete_says_so():
    result = server.list_users_without_mfa()
    assert result["reportIncomplete"] is False
    assert result["unknownCount"] == 0 and result["unknownUsers"] == []
    assert "note" not in result and result["scanComplete"] is True


def test_empty_mfa_report_is_not_reported_as_everyone_has_mfa(monkeypatch):
    # A new tenant: Microsoft's report hasn't filled in yet.
    monkeypatch.setattr(server._backend, "users_without_mfa", lambda: [])
    monkeypatch.setattr(server._backend, "registration_details", lambda: ([], True))
    result = server.list_users_without_mfa()
    enabled, _ = server._backend.enabled_users()
    # count stays 0 (no one confirmed without MFA), but it never stands alone:
    # every enabled user comes back as unknown.
    assert result["count"] == 0
    assert result["reportIncomplete"] is True
    assert result["unknownCount"] == len(enabled) == 9
    assert {row["userPrincipalName"] for row in result["unknownUsers"]} == {
        user["userPrincipalName"] for user in enabled}
    assert all(row["isMfaRegistered"] is None for row in result["unknownUsers"])
    assert "missing 9 of 9 enabled users; results are incomplete" in result["note"]


def test_partly_filled_mfa_report_lists_only_the_missing_users(monkeypatch):
    full_report, _ = server._backend.registration_details()
    monkeypatch.setattr(server._backend, "registration_details", lambda: (full_report[:3], True))
    result = server.list_users_without_mfa()
    reported = {row["userPrincipalName"] for row in full_report[:3]}
    assert result["reportIncomplete"] is True
    assert result["unknownCount"] == 6
    assert not reported & {row["userPrincipalName"] for row in result["unknownUsers"]}
    assert "missing 6 of 9" in result["note"]


def test_mfa_unknown_users_skip_disabled_accounts_and_keep_no_mailbox_users(monkeypatch):
    # Disabled users (frank, liam, mia) are never unknown. A user with no
    # mailbox (jamal) is still an enabled account, so it is still checked.
    monkeypatch.setattr(server._backend, "registration_details", lambda: ([], True))
    upns = {row["userPrincipalName"] for row in server.list_users_without_mfa()["unknownUsers"]}
    disabled = {user["userPrincipalName"] for user in server._backend.users if not user["accountEnabled"]}
    assert disabled and not upns & disabled
    assert any(upn.startswith("jamal") for upn in upns)


def test_mfa_unknown_users_are_capped(monkeypatch):
    many = [{"id": f"u{i}", "userPrincipalName": f"u{i}@contoso.com", "displayName": f"U{i}"} for i in range(30)]
    monkeypatch.setattr(server._backend, "enabled_users", lambda: (many, True))
    monkeypatch.setattr(server._backend, "registration_details", lambda: ([], True))
    result = server.list_users_without_mfa()
    assert result["unknownCount"] == 30 and len(result["unknownUsers"]) == 25
    assert "first 25 of 30" in result["note"]


def test_privileged_users_notes_unknown_mfa_status(monkeypatch):
    monkeypatch.setattr(server._backend, "admin_registration_details", lambda: ([], True))
    result = server.list_privileged_users()
    assert "unknown for 3 admin user(s)" in result["note"]


# ---- list_external_forwarding_rules ----

def forwarding_by_user():
    result = server.list_external_forwarding_rules()
    return result, {row["userPrincipalName"]: row for row in result["results"]}


def test_forwarding_finds_external_rules():
    result, rows = forwarding_by_user()
    assert rows["ben.carter@contoso.com"] == {
        "userPrincipalName": "ben.carter@contoso.com",
        "displayName": "Ben Carter",
        "ruleName": "Send to personal",
        "isEnabled": True,
        "action": "forwardTo",
        "externalRecipients": ["ben.carter.home@gmail.com"],
    }
    assert result["scanComplete"] is True and "note" not in result


def test_forwarding_lists_only_the_external_recipients_of_a_mixed_rule():
    _, rows = forwarding_by_user()
    assert rows["grace.kim@contoso.com"]["action"] == "forwardAsAttachmentTo"
    assert rows["grace.kim@contoso.com"]["externalRecipients"] == ["grace.archive@outlook.com"]


def test_forwarding_ignores_internal_rules_case_insensitively():
    _, rows = forwarding_by_user()
    assert "hassan.ali@contoso.com" not in rows  # forwards to Jamal.Wright@CONTOSO.com


def test_forwarding_lists_disabled_rules_last():
    result, rows = forwarding_by_user()
    elena = rows["elena.rossi@contoso.com"]
    assert elena["isEnabled"] is False and elena["action"] == "redirectTo"
    assert result["results"][-1]["userPrincipalName"] == "elena.rossi@contoso.com"
    assert [row["isEnabled"] for row in result["results"]] == [True, True, False]


def test_forwarding_skips_disabled_accounts_and_users_without_a_mailbox():
    _, rows = forwarding_by_user()
    assert "frank.osei@contoso.com" not in rows  # account disabled, so not scanned
    assert "jamal.wright@contoso.com" not in rows  # no mailbox (inbox_rules returns None)


def test_forwarding_says_partial_when_users_exceed_max_scan(monkeypatch):
    monkeypatch.setattr(config, "MAX_SCAN", 3)
    result = server.list_external_forwarding_rules()
    assert result["scanComplete"] is False
    assert "may be partial" in result["note"]
    assert [row["userPrincipalName"] for row in result["results"]] == ["ben.carter@contoso.com"]


# ---- list_privileged_users ----

def test_privileged_admin_without_mfa_sorts_first():
    result = server.list_privileged_users()
    names = [row["displayName"] for row in result["results"]]
    assert names == ["Carla Diaz", "Ava Nguyen", "Ben Carter", "Contoso Mail Backup"]
    assert result["results"][0]["isMfaRegistered"] is False
    assert result["scanComplete"] is True


def test_privileged_roles_merge_for_a_user_with_two_roles():
    ava = server.list_privileged_users()["results"][1]
    assert ava == {
        "userPrincipalName": "ava.nguyen@contoso.com",
        "displayName": "Ava Nguyen",
        "principalType": "user",
        "roles": ["Global Administrator", "User Administrator"],
        "isMfaRegistered": True,
    }


def test_privileged_service_principal_has_no_mfa_status():
    backup = server.list_privileged_users()["results"][3]
    assert backup["principalType"] == "servicePrincipal"
    assert backup["isMfaRegistered"] is None and backup["userPrincipalName"] is None


def test_privileged_global_admin_count_without_a_note():
    result = server.list_privileged_users()
    assert result["globalAdminCount"] == 2
    assert "note" not in result


def test_privileged_note_for_only_one_global_admin():
    global_admins = server._backend.roles[0]["members"]
    global_admins[:] = global_admins[:1]
    result = server.list_privileged_users()
    assert result["globalAdminCount"] == 1
    assert "emergency-access" in result["note"]


def test_privileged_note_for_five_or_more_global_admins():
    global_admins = server._backend.roles[0]["members"]
    for number in range(3):
        global_admins.append({"@odata.type": "#microsoft.graph.user", "id": f"extra-{number}",
                              "userPrincipalName": f"extra{number}@contoso.com", "displayName": f"Extra {number}"})
    result = server.list_privileged_users()
    assert result["globalAdminCount"] == 5
    assert "fewer than five" in result["note"]


# ---- find_licensed_disabled_users ----

def test_licensed_disabled_users_found_most_licenses_first():
    result = server.find_licensed_disabled_users()
    assert result["results"] == [
        {"userPrincipalName": "liam.brooks@contoso.com", "displayName": "Liam Brooks",
         "licenses": ["SPE_E3", "FLOW_FREE"]},
        {"userPrincipalName": "frank.osei@contoso.com", "displayName": "Frank Osei", "licenses": ["SPB"]},
    ]
    assert result["scanComplete"] is True


def test_licensed_disabled_users_excludes_unlicensed_and_enabled():
    upns = [row["userPrincipalName"] for row in server.find_licensed_disabled_users()["results"]]
    assert "mia.torres@contoso.com" not in upns  # disabled, but no licenses
    assert "ben.carter@contoso.com" not in upns  # licensed, but enabled


def test_licenses_held_counts_every_license_even_past_the_row_cap(monkeypatch):
    monkeypatch.setattr(config, "MAX_ROWS", 1)
    result = server.find_licensed_disabled_users()
    assert result["count"] == 1 and result["truncated"] is True
    assert result["licensesHeld"] == 3


# ---- conditional_access_summary ----

def ca_policy(name):
    return next(policy for policy in server._backend.conditional_access["policies"] if policy["displayName"] == name)


def test_ca_flags_match_the_test_tenant():
    result = server.conditional_access_summary()
    assert result["securityDefaultsEnabled"] is False
    assert result["mfaRequiredForAllUsers"] is True
    assert result["legacyAuthBlocked"] is False
    assert result["reportOnlyCount"] == 1
    assert "report-only, so legacy sign-in is not blocked" in result["note"]
    assert "Nothing in this tenant requires MFA" not in result["note"]
    assert result["scanComplete"] is True


def test_ca_rows_are_trimmed_and_enforced_first():
    rows = server.conditional_access_summary()["results"]
    assert [row["state"] for row in rows] == ["enabled", "enabledForReportingButNotEnforced", "disabled"]
    assert rows[0] == {"displayName": "Require MFA for all users", "state": "enabled", "grantControls": ["mfa"],
                       "targetsAllUsers": True, "excludedCount": 1}
    assert rows[2]["targetsAllUsers"] is False and rows[2]["excludedCount"] == 1


def test_ca_report_only_never_counts_as_enforcing():
    ca_policy("Require MFA for all users")["state"] = "enabledForReportingButNotEnforced"
    result = server.conditional_access_summary()
    assert result["mfaRequiredForAllUsers"] is False
    assert "Nothing in this tenant requires MFA for all users." in result["note"]


def test_ca_enforced_legacy_block_counts():
    ca_policy("Block legacy authentication")["state"] = "enabled"
    result = server.conditional_access_summary()
    assert result["legacyAuthBlocked"] is True
    assert "note" not in result


def test_ca_legacy_block_for_one_group_is_not_tenant_wide():
    policy = ca_policy("Block legacy authentication")
    policy["state"] = "enabled"
    policy["conditions"]["users"]["includeUsers"] = []
    policy["conditions"]["users"]["includeGroups"] = ["group-pilot"]
    assert server.conditional_access_summary()["legacyAuthBlocked"] is False


def test_ca_mfa_policy_for_legacy_clients_only_is_not_everyone():
    ca_policy("Require MFA for all users")["conditions"]["clientAppTypes"] = ["exchangeActiveSync"]
    assert server.conditional_access_summary()["mfaRequiredForAllUsers"] is False


def test_ca_authentication_strength_counts_as_mfa():
    policy = ca_policy("Require MFA for all users")
    policy["grantControls"] = {"operator": "OR", "builtInControls": [], "authenticationStrength": {"id": "00000000-0000-0000-0000-000000000002"}}
    assert server.conditional_access_summary()["mfaRequiredForAllUsers"] is True


def test_ca_security_defaults_alone_cover_mfa_and_legacy_auth():
    server._backend.conditional_access["securityDefaults"]["isEnabled"] = True
    server._backend.conditional_access["policies"] = []
    result = server.conditional_access_summary()
    assert result["securityDefaultsEnabled"] is True
    assert result["legacyAuthBlocked"] is True
    assert result["count"] == 0 and "note" not in result


# ---- list_risky_app_consents ----

def test_risky_consents_found_and_sorted():
    result = server.list_risky_app_consents()
    assert result["results"] == [
        {"appName": "Fake Mail Reader", "verifiedPublisher": None,
         "consentScope": "whole organization", "riskyScopes": ["Mail.ReadWrite"]},
        {"appName": "QuickNotes Sync", "verifiedPublisher": None,
         "consentScope": "2 users", "riskyScopes": ["Mail.Read", "Mail.ReadWrite"]},
        {"appName": "DocuDrive Pro", "verifiedPublisher": "DocuDrive Inc.",
         "consentScope": "whole organization", "riskyScopes": ["Files.Read.All"]},
    ]
    assert result["scanComplete"] is True


def test_risky_consents_skip_microsoft_and_harmless_apps():
    names = [row["appName"] for row in server.list_risky_app_consents()["results"]]
    assert "Microsoft Office" not in names  # owned by Microsoft, even with Mail.Read
    assert "Weather Widget" not in names  # only User.Read


def test_risky_consents_count_each_user_once():
    server._backend.grants.append({"id": "g7", "clientId": "sp-quicknotes", "consentType": "Principal",
                                   "principalId": "00000000-0000-0000-0000-000000000002",
                                   "resourceId": "sp-other-api", "scope": "Mail.Send"})
    quicknotes = server.list_risky_app_consents()["results"][1]
    assert quicknotes["consentScope"] == "2 users"  # Ben's second grant doesn't make it 3
    assert quicknotes["riskyScopes"] == ["Mail.Read", "Mail.ReadWrite", "Mail.Send"]


def test_risky_consent_for_a_deleted_app_still_shows():
    del server._backend.service_principals["sp-quicknotes"]
    names = [row["appName"] for row in server.list_risky_app_consents()["results"]]
    assert "Unknown app (sp-quicknotes)" in names


# ---- tenant_health_report ----

def report_by_check():
    result = server.tenant_health_report()
    return result, {row["check"]: row for row in result["results"]}


def make_tenant_healthy(monkeypatch):
    """Patch the mock tenant so every check passes."""
    backend = server._backend
    monkeypatch.setattr(backend, "users_without_mfa", lambda: [])
    monkeypatch.setattr(backend, "inactive_users", lambda cutoff: [])
    monkeypatch.setattr(backend, "inbox_rules", lambda user_id: [])
    monkeypatch.setattr(backend, "admin_registration_details",
                        lambda: ([{"id": user["id"], "isMfaRegistered": True} for user in backend.users], True))
    monkeypatch.setattr(backend, "disabled_users", lambda: ([], True))
    monkeypatch.setattr(backend, "permission_grants", lambda: ([], True))
    monkeypatch.setattr(backend, "managed_devices", lambda: ([], True))
    ca_policy("Block legacy authentication")["state"] = "enabled"


def test_health_report_mock_tenant_findings():
    result, checks = report_by_check()
    assert checks["Users without MFA"]["finding"] == "3 users have no MFA registered."
    assert checks["Admin accounts"]["finding"] == "1 admin has no MFA registered."
    assert checks["External mail forwarding"]["finding"] == (
        "2 mailboxes forward mail outside the company. 1 mailbox has only a disabled external forwarding rule.")
    assert checks["External mail forwarding"]["count"] == 3
    assert checks["Licenses on disabled accounts"]["finding"] == "2 disabled accounts still hold 3 licenses."
    assert checks["Conditional Access"]["finding"] == (
        "Legacy authentication is not blocked (the blocking policy is report-only).")
    assert checks["Risky app consents"]["finding"] == (
        "3 third-party apps can access mail, files, contacts or the directory; 2 from unverified publishers.")
    assert checks["Inactive users (90 days)"]["count"] == 3
    assert checks["Device risks (30 days)"]["finding"] == (
        "3 devices need attention: 2 not synced in 30 days, 2 noncompliant.")
    assert all(row["detailsTool"] for row in result["results"])
    assert result["summary"] == "8 warnings, 0 unavailable, 0 ok."


def test_health_report_all_ok(monkeypatch):
    make_tenant_healthy(monkeypatch)
    result = server.tenant_health_report()
    assert {row["status"] for row in result["results"]} == {"ok"}
    assert result["summary"] == "0 warnings, 0 unavailable, 8 ok."


def test_health_report_mixed_puts_warnings_first(monkeypatch):
    monkeypatch.setattr(server._backend, "disabled_users", lambda: ([], True))
    monkeypatch.setattr(server._backend, "permission_grants", lambda: ([], True))
    statuses = [row["status"] for row in server.tenant_health_report()["results"]]
    assert statuses == ["warning"] * 6 + ["ok"] * 2


def test_health_report_one_failing_check_is_unavailable_and_the_rest_run(monkeypatch):
    from errors import GraphError

    def refuse():
        raise GraphError("Microsoft Graph refused this call (403). ... DelegatedPermissionGrant.Read.All ...")

    monkeypatch.setattr(server._backend, "permission_grants", refuse)
    result, checks = report_by_check()
    consents = checks["Risky app consents"]
    assert consents["status"] == "unavailable" and "DelegatedPermissionGrant.Read.All" in consents["finding"]
    assert [row["status"] for row in result["results"]].count("warning") == 7
    assert result["results"][7]["check"] == "Risky app consents"  # after warnings
    assert result["summary"] == "7 warnings, 1 unavailable, 0 ok."


def test_health_report_writes_one_audit_line_and_no_names(mock_tenant):
    result = server.tenant_health_report()
    entries = read_audit(mock_tenant)
    assert [entry["tool"] for entry in entries] == ["tenant_health_report"]
    text = json.dumps(result).lower()
    for name in ["carla", "ben.carter", "frank", "fake mail reader", "gmail.com"]:
        assert name not in text


# ---- find_device_risks ----

def test_device_risks_reasons_and_order():
    result = server.find_device_risks()
    assert [(row["deviceName"], row["reasons"]) for row in result["results"]] == [
        ("LAPTOP-DEV03", ["stale", "noncompliant"]),
        ("LAPTOP-BEN02", ["stale"]),
        ("IPHONE-CARLA", ["noncompliant"]),
    ]
    assert result["scanComplete"] is True


def test_device_risks_rows_are_trimmed():
    row = server.find_device_risks()["results"][1]
    assert row == {"deviceName": "LAPTOP-BEN02", "userPrincipalName": "ben.carter@contoso.com",
                   "operatingSystem": "Windows", "osVersion": "10.0.22631.4460", "complianceState": "compliant",
                   "lastSyncDateTime": "2026-10-02T12:00:00Z", "reasons": ["stale"]}


def test_device_risks_healthy_device_excluded():
    names = [row["deviceName"] for row in server.find_device_risks()["results"]]
    assert "LAPTOP-AVA01" not in names  # compliant, synced 2 days ago


def test_device_risks_days_changes_what_is_stale():
    names = [row["deviceName"] for row in server.find_device_risks(days=60)["results"]]
    assert "LAPTOP-BEN02" not in names  # 45 days is not stale at 60
    names = [row["deviceName"] for row in server.find_device_risks(days=1)["results"]]
    assert "LAPTOP-AVA01" in names  # 2 days is stale at 1


def test_device_risks_never_synced_counts_as_stale(monkeypatch):
    monkeypatch.setattr(server._backend, "managed_devices", lambda: ([
        {"deviceName": "NEW-PC", "complianceState": "unknown", "lastSyncDateTime": "0001-01-01T00:00:00Z"}], True))
    assert server.find_device_risks()["results"][0]["reasons"] == ["stale"]


def test_device_risks_rejects_bad_days():
    assert "between 1 and 365" in server.find_device_risks(days=0)["error"]
    assert "between 1 and 365" in server.find_device_risks(days=366)["error"]


# ---- recent_sign_ins ----

def test_sign_ins_show_newest_first_with_the_reason():
    result = server.recent_sign_ins(upn="carla.diaz@contoso.com")
    assert [row["result"] for row in result["results"]] == ["failed", "failed", "success"]
    assert result["results"][0]["errorCode"] == 50126 and "invalid username or password" in result["results"][0]["reason"]
    assert (result["failedCount"], result["lastResult"]) == (2, "failed")


def test_an_old_failure_followed_by_a_success_is_not_a_current_problem():
    result = server.recent_sign_ins(upn="elena.rossi@contoso.com")
    assert [row["result"] for row in result["results"]] == ["success", "interrupted", "failed"]
    assert (result["failedCount"], result["lastResult"]) == (1, "success")


def test_sign_ins_respect_the_day_window():
    assert server.recent_sign_ins(upn="hassan.ali@contoso.com")["count"] == 1
    assert server.recent_sign_ins(upn="hassan.ali@contoso.com", days=30)["count"] == 2


def test_no_sign_ins_is_not_reported_as_working():
    result = server.recent_sign_ins(upn="ivy.chen@contoso.com")
    assert result["count"] == 0 and result["lastResult"] is None
    assert "doesn't show whether sign-in works" in result["note"]


def test_sign_ins_reject_bad_input():
    assert "days must be" in server.recent_sign_ins(upn="ava.nguyen@contoso.com", days=31)["error"]
    assert "not a UPN" in server.recent_sign_ins(upn="ava")["error"]
    assert server.recent_sign_ins(upn="nobody@contoso.com")["found"] is False


# ---- mailbox_status ----

@pytest.mark.parametrize("upn, state", [
    ("ava.nguyen@contoso.com", "ok"),
    ("dev.patel@contoso.com", "warning"),
    ("elena.rossi@contoso.com", "cannotSend"),
    ("grace.kim@contoso.com", "cannotSendOrReceive"),
])
def test_mailbox_states(upn, state):
    assert server.mailbox_status(upn=upn)["state"] == state


def test_mailbox_sizes_and_report_date():
    result = server.mailbox_status(upn="ava.nguyen@contoso.com")
    assert (result["usedGB"], result["sendLimitGB"], result["reportDate"]) == (22.5, 99.0, "2026-11-14")


def test_no_mailbox_is_said_plainly():
    result = server.mailbox_status(upn="jamal.wright@contoso.com")
    assert result["hasMailbox"] is False and "no Exchange Online mailbox" in result["note"]


def test_mailbox_missing_from_the_report_is_unknown_not_ok(mock_tenant):
    result = server.mailbox_status(upn="ivy.chen@contoso.com")
    assert result["state"] == "unknown" and result["reportIncomplete"] is True
    assert read_audit(mock_tenant)[0]["reportIncomplete"] is True


def test_hidden_names_in_the_report_are_explained(monkeypatch):
    rows = [{**row, "User Principal Name": "A1B2C3D4"} for row in server._backend.mailbox_usage()]
    monkeypatch.setattr(server._backend, "mailbox_usage", lambda: rows)
    result = server.mailbox_status(upn="ava.nguyen@contoso.com")
    assert result["state"] == "unknown" and "hides names" in result["note"]


def usage_row(**changes):
    row = next(r for r in MockBackend(now=FROZEN_NOW).mailbox_usage() if r["User Principal Name"].startswith("ava"))
    return {**row, **changes}


@pytest.mark.parametrize("changes, state", [
    ({"Prohibit Send Quota (Byte)": ""}, "unknown"),  # below the limits we can see, but one is missing
    ({"Prohibit Send Quota (Byte)": "", "Storage Used (Byte)": str(100 * 1024**3)}, "cannotSendOrReceive"),
    ({"Storage Used (Byte)": ""}, "unknown"),
    ({"Report Refresh Date": "2026-05-01"}, "unknown"),
    ({"Report Refresh Date": ""}, "unknown"),
    ({"Report Refresh Date": "2030-01-01"}, "unknown"),
])
def test_gaps_or_an_old_report_never_read_as_ok(monkeypatch, changes, state):
    monkeypatch.setattr(server._backend, "mailbox_usage", lambda: [usage_row(**changes)])
    assert server.mailbox_status(upn="ava.nguyen@contoso.com")["state"] == state


def test_a_deleted_mailbox_row_is_ignored(monkeypatch):
    monkeypatch.setattr(server._backend, "mailbox_usage", lambda: [usage_row(**{"Is Deleted": "True"})])
    assert server.mailbox_status(upn="ava.nguyen@contoso.com")["state"] == "unknown"


def test_an_issue_with_no_resolved_flag_counts_as_open(monkeypatch):
    service = {"service": "Exchange Online", "status": "serviceOperational", "issues": [{"id": "EX1", "title": "t"}]}
    monkeypatch.setattr(server._backend, "service_health", lambda: ([service], True))
    assert server.service_health()["results"][0]["openIssues"][0]["id"] == "EX1"


def test_a_partial_service_list_says_so(monkeypatch):
    monkeypatch.setattr(server._backend, "service_health", lambda: ([{"service": "Exchange Online", "status": "serviceOperational"}], False))
    result = server.service_health()
    assert result["scanComplete"] is False and result["checkedServices"] == ["Exchange Online"]


# ---- service_health ----

def test_service_health_lists_only_current_problems():
    result = server.service_health()
    assert [row["service"] for row in result["results"]] == ["Microsoft Teams"]
    assert result["results"][0]["openIssues"][0]["id"] == "TM100002"
    assert (result["servicesChecked"], result["reportIncomplete"]) == (3, False)


def test_no_services_returned_is_unknown_not_healthy(monkeypatch):
    monkeypatch.setattr(server._backend, "service_health", lambda: ([], True))
    result = server.service_health()
    assert result["count"] == 0 and result["reportIncomplete"] is True and "unknown" in result["note"]


def test_a_status_microsoft_adds_later_counts_as_a_problem(monkeypatch):
    monkeypatch.setattr(server._backend, "service_health",
                        lambda: ([{"service": "Exchange Online", "status": "somethingNew", "issues": []}], True))
    assert server.service_health()["count"] == 1


# ---- guardrail: row cap ----

def test_row_cap_truncates_and_says_so(monkeypatch):
    monkeypatch.setattr(config, "MAX_ROWS", 2)
    result = server.list_users_without_mfa()  # 3 users match
    assert result["count"] == 2
    assert len(result["results"]) == 2
    assert result["truncated"] is True
    assert "truncated" in result["note"]


def test_row_cap_default_is_25():
    assert config.MAX_ROWS == 25


def test_mark_scan_complete_adds_no_note():
    from guardrails import cap_rows, mark_scan
    result = mark_scan(cap_rows([{"a": 1}]), complete=True)
    assert result["scanComplete"] is True and "note" not in result


def test_mark_scan_partial_keeps_the_truncation_note(monkeypatch):
    from guardrails import cap_rows, mark_scan
    monkeypatch.setattr(config, "MAX_ROWS", 1)
    result = mark_scan(cap_rows([{"a": 1}, {"a": 2}]), complete=False)
    assert result["scanComplete"] is False
    assert "truncated" in result["note"] and "may be partial" in result["note"]


# ---- guardrail: field trimming ----

def test_no_tool_leaks_personal_fields():
    outputs = [
        server.get_user(upn="ava.nguyen@contoso.com"),
        server.license_summary(),
        server.list_users_without_mfa(),
        server.find_inactive_users(days=1),
        server.list_external_forwarding_rules(),
        server.list_privileged_users(),
        server.find_licensed_disabled_users(),
        server.conditional_access_summary(),
        server.list_risky_app_consents(),
        server.tenant_health_report(),
        server.find_device_risks(days=1),
        server.recent_sign_ins(upn="carla.diaz@contoso.com", days=30),
        server.mailbox_status(upn="grace.kim@contoso.com"),
        server.service_health(),
    ]
    text = json.dumps(outputs)
    for forbidden in FORBIDDEN:
        assert forbidden not in text


def test_list_tools_return_only_listed_fields():
    mfa_row = server.list_users_without_mfa()["results"][0]
    assert set(mfa_row) == {"userPrincipalName", "userDisplayName", "methodsRegistered"}
    inactive_row = server.find_inactive_users()["results"][0]
    assert set(inactive_row) == {"displayName", "userPrincipalName", "lastSignInDateTime"}


# ---- guardrail: audit log ----

def test_audit_log_records_every_call(mock_tenant):
    server.get_user(upn="ava.nguyen@contoso.com")
    server.find_inactive_users(days=90)
    entries = read_audit(mock_tenant)
    assert [entry["tool"] for entry in entries] == ["get_user", "find_inactive_users"]
    assert entries[0]["inputs"] == {"upn": "ava.nguyen@contoso.com"}
    assert entries[0]["row_count"] == 1
    assert entries[1]["row_count"] == 3
    assert all(entry["status"] == "success" and entry["timestamp"] for entry in entries)


def test_audit_log_records_errors(mock_tenant):
    server.get_user(upn="not-a-upn")
    entry = read_audit(mock_tenant)[0]
    assert entry["status"] == "error"
    assert entry["row_count"] == 0
    assert "not a UPN" in entry["error"]


def test_audit_log_never_contains_user_data(mock_tenant):
    server.list_users_without_mfa()
    assert "carla.diaz" not in mock_tenant.read_text(encoding="utf-8")


def test_audit_log_records_the_mode_on_every_line(mock_tenant):
    server.license_summary()
    server.get_user(upn="not-a-upn")  # an error line too
    assert [entry["mode"] for entry in read_audit(mock_tenant)] == ["mock", "mock"]


def test_audit_log_marks_an_incomplete_mfa_result(mock_tenant, monkeypatch):
    monkeypatch.setattr(server._backend, "users_without_mfa", lambda: [])
    monkeypatch.setattr(server._backend, "registration_details", lambda: ([], True))
    server.list_users_without_mfa()
    entry = read_audit(mock_tenant)[0]
    assert entry["row_count"] == 0 and entry["status"] == "success"
    assert entry["reportIncomplete"] is True


def test_audit_log_marks_unknown_admin_mfa(mock_tenant, monkeypatch):
    monkeypatch.setattr(server._backend, "admin_registration_details", lambda: ([], True))
    result = server.list_privileged_users()
    assert result["reportIncomplete"] is True
    assert read_audit(mock_tenant)[0]["reportIncomplete"] is True


def test_audit_log_leaves_complete_results_unmarked(mock_tenant):
    assert server.list_users_without_mfa()["reportIncomplete"] is False
    assert server.list_privileged_users()["reportIncomplete"] is False
    assert all("reportIncomplete" not in entry for entry in read_audit(mock_tenant))


# ---- tool annotations ----

def test_every_tool_is_annotated_read_only():
    import asyncio

    tools = {tool.name: tool for tool in asyncio.run(server.mcp.list_tools())}
    assert set(tools) == {"get_user", "license_summary", "list_users_without_mfa", "find_inactive_users",
                          "list_external_forwarding_rules", "list_privileged_users",
                          "find_licensed_disabled_users", "conditional_access_summary",
                          "list_risky_app_consents", "tenant_health_report", "find_device_risks",
                          "recent_sign_ins", "mailbox_status", "service_health", "user_security_check"}
    for name, tool in tools.items():
        assert tool.annotations is not None, name
        assert tool.annotations.read_only_hint is True, name
        assert tool.annotations.destructive_hint is False, name