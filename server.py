"""The MCP server: read-only Microsoft 365 admin and security tools for Claude.

PowerShell comparison: this file is the module, and each @mcp.tool() function
is one cmdlet. Claude reads the docstrings (like Get-Help text) to decide
which tool answers the question it was asked.
"""

import re
from datetime import date, datetime, timedelta, timezone

# MCPServer is the class that turns plain Python functions into MCP tools.
# (In version 1 of the SDK it was called FastMCP. Same idea, new name.)
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

import config
from errors import GraphError
from guardrails import add_note, audited, cap_rows, mark_scan, trim
from mock_backend import MockBackend

mcp = MCPServer("m365-admin")

# The only user fields Claude is ever shown. No phone numbers, no addresses.
USER_FIELDS = ["displayName", "userPrincipalName", "accountEnabled", "jobTitle", "department"]
MFA_FIELDS = ["userPrincipalName", "userDisplayName", "methodsRegistered"]

# Hints sent to the MCP client with every tool. They tell Claude (and the app
# showing you the tool) that these tools only read, never delete, give the same
# answer when repeated, and reach outside this machine (to Microsoft Graph).
# They are hints, not enforcement: the read-only Entra permissions do that.
READ_ONLY = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)

_backend = None  # created on first use, then reused


def get_backend():
    """Return the data source chosen by MODE in .env (mock or graph)."""
    global _backend
    if _backend is None:
        if config.MODE == "mock":
            _backend = MockBackend()
        elif config.MODE == "graph":
            from graph_backend import GraphBackend  # imported here so mock mode never needs Microsoft

            _backend = GraphBackend()
        else:
            raise RuntimeError(f"MODE must be 'mock' or 'graph' in .env, but it is '{config.MODE}'.")
    return _backend


# ---- Check helpers ----
# Each check's logic lives in a plain function that takes the backend and
# returns rows. The tool below it adds the row cap, and @audited writes one
# audit line. The health report (v2) calls these same helpers directly, so one
# report writes one audit line, not one per check.


def _users_without_mfa_rows(backend) -> list[dict]:
    """Users with no MFA method registered, trimmed to MFA_FIELDS."""
    return [trim(row, MFA_FIELDS) for row in backend.users_without_mfa()]


def _mfa_report_gap(backend) -> tuple[list[dict] | None, int, bool]:
    """The enabled users Microsoft's MFA registration report doesn't list.

    Returns (missing_users, enabled_count, complete). Each missing user is
    {userPrincipalName, displayName, isMfaRegistered: None}: None means
    unknown, the same as list_privileged_users. An empty or partial report must
    never read as "everyone has MFA", so the MFA tools list these users as
    unknown. If either list hit MAX_SCAN, the comparison would miscount, so
    missing_users is None and complete is False.
    """
    users, users_complete = backend.enabled_users()
    report, report_complete = backend.registration_details()
    if not (users_complete and report_complete):
        return None, len(users), False
    reported = {row["id"] for row in report}
    missing = [
        {"userPrincipalName": user["userPrincipalName"], "displayName": user["displayName"],
         "isMfaRegistered": None}
        for user in users
        if user["id"] not in reported
    ]
    return missing, len(users), True


def _inactive_user_rows(backend, days: int) -> list[dict]:
    """Users whose last sign-in was at least `days` days ago."""
    if not 1 <= days <= 3650:
        raise ValueError("days must be between 1 and 3650.")
    now = getattr(backend, "now", None) or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    return [
        {
            "displayName": user["displayName"],
            "userPrincipalName": user["userPrincipalName"],
            "lastSignInDateTime": user["signInActivity"]["lastSignInDateTime"],
        }
        for user in backend.inactive_users(cutoff)
    ]


FORWARD_ACTIONS = ["forwardTo", "redirectTo", "forwardAsAttachmentTo"]


def _domain(address: str) -> str:
    """The part of an email address after the @, lowercased."""
    return address.rsplit("@", 1)[-1].lower()


def _outside_rules(rules: list[dict] | None, internal: set[str]) -> list[dict]:
    """The rules that send mail outside. None means there's no mailbox, so there are no rules."""
    found = []
    for rule in rules or []:
        actions = rule.get("actions") or {}
        for action in FORWARD_ACTIONS:
            recipients = [r["emailAddress"]["address"] for r in actions.get(action) or []]
            external = [address for address in recipients if _domain(address) not in internal]
            if external:
                found.append({"ruleName": rule.get("displayName"), "isEnabled": rule.get("isEnabled", False),
                              "action": action, "externalRecipients": external})
    return found


def _forwarding_findings(backend) -> tuple[list[dict], bool]:
    """Inbox rules that send mail to an address outside the tenant's verified domains.

    Returns (rows, complete). One row per rule and forwarding action, listing
    only the outside recipients. Rules that forward only internally are not
    findings. Enabled rules sort first.
    """
    internal = {domain["name"].lower() for domain in backend.verified_domains()}
    users, complete = backend.enabled_users()
    rows = []
    for user in users:
        found = _outside_rules(backend.inbox_rules(user["id"]), internal)
        rows += [{"userPrincipalName": user["userPrincipalName"], "displayName": user["displayName"], **rule} for rule in found]
    rows.sort(key=lambda row: (not row["isEnabled"], row["userPrincipalName"]))
    return rows, complete


PRINCIPAL_TYPES = {
    "#microsoft.graph.user": "user",
    "#microsoft.graph.servicePrincipal": "servicePrincipal",
    "#microsoft.graph.group": "group",
}


def _privileged_findings(backend) -> tuple[list[dict], bool, int]:
    """Everyone holding an admin role, with their roles merged and their MFA status.

    Returns (rows, complete, global_admin_count). MFA status is only known for
    users; service principals and groups get isMfaRegistered None. Users without
    MFA sort first, then whoever holds the most roles.
    """
    roles, complete = backend.directory_roles()
    registration, registration_complete = backend.admin_registration_details()
    complete = complete and registration_complete
    mfa_by_id = {row["id"]: row["isMfaRegistered"] for row in registration}

    by_member: dict[str, dict] = {}
    global_admin_count = 0
    for role in roles:
        members, members_complete = backend.role_members(role["id"])
        complete = complete and members_complete
        if role.get("roleTemplateId") == config.GLOBAL_ADMIN_TEMPLATE_ID:
            global_admin_count += len(members)
        for member in members:
            principal_type = PRINCIPAL_TYPES.get(member.get("@odata.type"), "other")
            row = by_member.setdefault(
                member["id"],
                {
                    "userPrincipalName": member.get("userPrincipalName"),
                    "displayName": member.get("displayName"),
                    "principalType": principal_type,
                    "roles": [],
                    # None when unknown: not a user, or missing from the report.
                    "isMfaRegistered": mfa_by_id.get(member["id"]) if principal_type == "user" else None,
                },
            )
            row["roles"].append(role["displayName"])

    rows = sorted(
        by_member.values(),
        key=lambda row: (row["isMfaRegistered"] is not False, -len(row["roles"]), row["displayName"] or ""),
    )
    return rows, complete, global_admin_count


def _global_admin_note(count: int) -> str | None:
    """Microsoft's guidance on how many Global Administrators a tenant should have."""
    if count >= 5:
        return f"There are {count} Global Administrators. Microsoft recommends fewer than five."
    if count == 1:
        return "There is only one Global Administrator. Add a second, emergency-access account."
    return None


def _licensed_disabled_findings(backend) -> tuple[list[dict], bool, int]:
    """Disabled accounts that still hold at least one license.

    Returns (rows, complete, licenses_held). Graph lists licenses by skuId, so
    each ID is turned into its part number (SPE_E3 and so on) using the
    tenant's subscribed SKUs. An ID the tenant doesn't list is shown as the raw
    ID rather than failing. Most licenses first.
    """
    names = {sku["skuId"]: sku["skuPartNumber"] for sku in backend.subscribed_skus()}
    users, complete = backend.disabled_users()
    rows = [
        {
            "userPrincipalName": user["userPrincipalName"],
            "displayName": user["displayName"],
            "licenses": [names.get(item["skuId"], item["skuId"]) for item in user.get("assignedLicenses") or []],
        }
        for user in users
    ]
    rows = [row for row in rows if row["licenses"]]
    rows.sort(key=lambda row: (-len(row["licenses"]), row["userPrincipalName"]))
    licenses_held = sum(len(row["licenses"]) for row in rows)
    return rows, complete, licenses_held


CA_STATE_ORDER = {"enabled": 0, "enabledForReportingButNotEnforced": 1, "disabled": 2}
LEGACY_CLIENT_TYPES = {"exchangeActiveSync", "other"}


def _covers_everyone(policy: dict) -> bool:
    """True if a policy targets all users and all cloud apps (Entra's "All resources")."""
    conditions = policy.get("conditions") or {}
    users = conditions.get("users") or {}
    apps = conditions.get("applications") or {}
    return "All" in (users.get("includeUsers") or []) and "All" in (apps.get("includeApplications") or [])


def _grant_controls(policy: dict) -> list[str]:
    """The built-in grant controls a policy requires, for example ["mfa"] or ["block"]."""
    return list((policy.get("grantControls") or {}).get("builtInControls") or [])


def _requires_mfa_for_everyone(policy: dict) -> bool:
    """An enforced policy that makes every user do MFA for every app, from any client."""
    grant = policy.get("grantControls") or {}
    client_types = (policy.get("conditions") or {}).get("clientAppTypes") or ["all"]
    return (
        policy.get("state") == "enabled"
        and _covers_everyone(policy)
        and "all" in client_types
        and ("mfa" in _grant_controls(policy) or bool(grant.get("authenticationStrength")))
    )


def _blocks_legacy_auth(policy: dict) -> bool:
    """A policy that blocks legacy sign-in (old mail protocols) for every user."""
    client_types = set((policy.get("conditions") or {}).get("clientAppTypes") or [])
    return _covers_everyone(policy) and bool(client_types & LEGACY_CLIENT_TYPES) and "block" in _grant_controls(policy)


def _conditional_access_findings(backend) -> dict:
    """Summarize Conditional Access: one row per policy plus tenant-wide flags.

    Report-only policies (enabledForReportingButNotEnforced) are logged by
    Entra but never applied, so they never count as enforcing anything.
    Returns a dict with rows, complete, and the flags.
    """
    policies, complete = backend.conditional_access_policies()
    security_defaults = bool(backend.security_defaults().get("isEnabled"))

    rows = []
    for policy in policies:
        users = (policy.get("conditions") or {}).get("users") or {}
        rows.append(
            {
                "displayName": policy.get("displayName"),
                "state": policy.get("state"),
                "grantControls": _grant_controls(policy),
                "targetsAllUsers": "All" in (users.get("includeUsers") or []),
                "excludedCount": sum(
                    len(users.get(key) or []) for key in ("excludeUsers", "excludeGroups", "excludeRoles")
                ),
            }
        )
    rows.sort(key=lambda row: (CA_STATE_ORDER.get(row["state"], 3), row["displayName"] or ""))

    enforced = [policy for policy in policies if policy.get("state") == "enabled"]
    report_only = [policy for policy in policies if policy.get("state") == "enabledForReportingButNotEnforced"]
    return {
        "rows": rows,
        "complete": complete,
        "securityDefaultsEnabled": security_defaults,
        "mfaRequiredForAllUsers": any(_requires_mfa_for_everyone(policy) for policy in enforced),
        # Security defaults block legacy authentication on their own.
        "legacyAuthBlocked": security_defaults or any(_blocks_legacy_auth(policy) for policy in enforced),
        "legacyAuthBlockReportOnly": any(_blocks_legacy_auth(policy) for policy in report_only),
        "reportOnlyCount": len(report_only),
    }


RISKY_SCOPE_NAMES = {scope.lower(): scope for scope in config.RISKY_SCOPES}


def _risky_consent_findings(backend) -> tuple[list[dict], bool]:
    """Third-party apps that users or admins let read mail, files, contacts, or write the directory.

    Returns (rows, complete). Grants are grouped by app. Apps owned by
    Microsoft are skipped. One row per app with at least one risky scope:
    "whole organization" if any risky grant is an admin consent, otherwise the
    number of distinct users who consented. Unverified publishers first, then
    whole-organization grants.
    """
    grants, complete = backend.permission_grants()
    by_app: dict[str, list[dict]] = {}
    for grant in grants:
        by_app.setdefault(grant["clientId"], []).append(grant)

    rows = []
    for app_id, app_grants in by_app.items():
        risky_grants = []
        scopes: set[str] = set()
        for grant in app_grants:
            # scope is one space-separated string, sometimes with extra spaces.
            found = {RISKY_SCOPE_NAMES[s.lower()] for s in (grant.get("scope") or "").split() if s.lower() in RISKY_SCOPE_NAMES}
            if found:
                risky_grants.append(grant)
                scopes |= found
        if not risky_grants:
            continue
        app = backend.service_principal(app_id)  # one lookup per app, only for risky ones
        if app and app.get("appOwnerOrganizationId") in config.MICROSOFT_TENANT_IDS:
            continue
        publisher = ((app or {}).get("verifiedPublisher") or {}).get("displayName")
        if any(grant.get("consentType") == "AllPrincipals" for grant in risky_grants):
            consent_scope = "whole organization"
        else:
            users = {grant.get("principalId") for grant in risky_grants}
            consent_scope = f"{len(users)} user" + ("" if len(users) == 1 else "s")
        rows.append(
            {
                "appName": (app or {}).get("displayName") or f"Unknown app ({app_id})",
                "verifiedPublisher": publisher,
                "consentScope": consent_scope,
                "riskyScopes": sorted(scopes),
            }
        )
    rows.sort(
        key=lambda row: (row["verifiedPublisher"] is not None, row["consentScope"] != "whole organization", row["appName"])
    )
    return rows, complete


DEVICE_FIELDS = ["deviceName", "userPrincipalName", "operatingSystem", "osVersion", "complianceState", "lastSyncDateTime"]


def _device_findings(backend, days: int) -> tuple[list[dict], bool]:
    """Intune devices that haven't synced in `days` days, or are noncompliant.

    Returns (rows, complete). A device can have both reasons. Dates are
    compared as text on their first 19 characters (YYYY-MM-DDTHH:MM:SS), which
    sorts the same as the dates and ignores Graph's fractional seconds. Intune
    reports a never-synced device as year 0001, so it counts as stale.
    Oldest sync first.
    """
    if not 1 <= days <= 365:
        raise ValueError("days must be between 1 and 365.")
    now = getattr(backend, "now", None) or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
    devices, complete = backend.managed_devices()
    rows = []
    for device in devices:
        reasons = []
        if (device.get("lastSyncDateTime") or "")[:19] <= cutoff:
            reasons.append("stale")
        if device.get("complianceState") == "noncompliant":
            reasons.append("noncompliant")
        if reasons:
            rows.append({**trim(device, DEVICE_FIELDS), "reasons": reasons})
    rows.sort(key=lambda row: row.get("lastSyncDateTime") or "")
    return rows, complete


# Codes that pause a sign-in rather than fail it, such as "now approve the MFA prompt".
# 50058 is a silent attempt by an app before the person has signed in, which Microsoft says to expect.
INTERRUPT_CODES = {50058, 50072, 50074, 50076, 50079, 50140}


def _clean_upn(upn: str) -> str:
    """Check that this is one sign-in address. A slash could point Graph at something else."""
    upn = upn.strip()
    if "@" not in upn or re.search(r"[\s/\\?]", upn):
        raise ValueError(f"'{upn}' is not a UPN. Pass a full sign-in address like jane@contoso.com.")
    return upn


def _require_user(backend, upn: str) -> dict | None:
    """Look up the person first, so a typo says "not found" and never "nothing wrong"."""
    upn = _clean_upn(upn)
    match = backend.get_user(upn)
    return match["user"] if match else None


def _sign_in_row(event: dict) -> dict:
    """One sign-in, trimmed. No IP address or location."""
    status = event.get("status") or {}
    code = status.get("errorCode")
    if code == 0:
        result = "success"
    elif code is None:
        result = "unknown"
    else:
        result = "interrupted" if code in INTERRUPT_CODES else "failed"
    return {
        "time": event.get("createdDateTime"),
        "appDisplayName": event.get("appDisplayName"),
        "clientAppUsed": event.get("clientAppUsed"),
        "result": result,
        "errorCode": code,
        "reason": status.get("failureReason") if result in ("failed", "interrupted") else None,
        "conditionalAccessStatus": event.get("conditionalAccessStatus"),
    }


GIGABYTE = 1024**3


def _bytes(row: dict, column: str) -> int | None:
    """A size from the usage report. The CSV holds text, and a limit can be blank."""
    value = (row.get(column) or "").strip()
    return int(value) if value.isdigit() else None


def _days_old(report_date: str | None, now: datetime) -> float:
    try:
        days = (now.date() - date.fromisoformat((report_date or "").strip())).days
        return days if days >= -1 else float("inf")  # a date in the future is wrong, not fresh
    except ValueError:
        return float("inf")  # no readable date, so don't trust it


def _mailbox_state(row: dict) -> str:
    """The same four states the Microsoft 365 admin center shows, or unknown."""
    used = _bytes(row, "Storage Used (Byte)")
    limits = [("cannotSendOrReceive", "Prohibit Send/Receive Quota (Byte)"),
              ("cannotSend", "Prohibit Send Quota (Byte)"),
              ("warning", "Issue Warning Quota (Byte)")]
    sizes = [(state, _bytes(row, column)) for state, column in limits]
    if used is None:
        return "unknown"
    reached = next((state for state, limit in sizes if limit is not None and used >= limit), None)
    if reached:
        return reached
    # Below every limit we can see. That's only "ok" if none of them is missing.
    return "unknown" if any(limit is None for _, limit in sizes) else "ok"


# Statuses that mean the service works. Anything else, including a status
# Microsoft adds later, is reported as a problem rather than assumed healthy.
WORKING_STATUSES = {"serviceOperational", "serviceRestored", "falsePositive", "postIncidentReviewPublished"}


def _service_problems(services: list[dict]) -> list[dict]:
    """Services that aren't working normally, or that have an open issue."""
    rows = []
    for service in services:
        open_issues = [
            trim(issue, ["id", "title", "classification", "startDateTime"])
            for issue in service.get("issues") or []
            if issue.get("isResolved") is not True  # a missing value isn't proof it's over
        ]
        if service.get("status") not in WORKING_STATUSES or open_issues:
            rows.append({"service": service.get("service"), "status": service.get("status"), "openIssues": open_issues})
    return rows


# ---- Health report checks ----
# Each check reuses a helper above and boils its rows down to a status
# ("ok" or "warning"), a count, and one plain sentence. No names, no rows:
# the report is a summary, and each check names the tool to run for details.


def _plural(count: int, word: str, plural: str | None = None) -> str:
    return f"{count} {word if count == 1 else (plural or word + 's')}"


def _check_mfa(backend) -> dict:
    missing_mfa = len(_users_without_mfa_rows(backend))
    missing_users, _, complete = _mfa_report_gap(backend)
    unknown = len(missing_users or [])
    sentences = []
    if missing_mfa:
        sentences.append(f"{_plural(missing_mfa, 'user')} {'has' if missing_mfa == 1 else 'have'} no MFA registered.")
    if unknown:
        sentences.append(f"MFA status is unknown for {_plural(unknown, 'user')}: Microsoft's report is incomplete.")
    finding = " ".join(sentences) or "Every user has MFA registered."
    return {"status": "warning" if sentences else "ok", "count": missing_mfa + unknown,
            "finding": finding, "detailsTool": "list_users_without_mfa", "complete": complete}


def _check_inactive(backend) -> dict:
    count = len(_inactive_user_rows(backend, 90))
    finding = (f"{_plural(count, 'user')} {'has' if count == 1 else 'have'} not signed in for 90 days or more."
               if count else "No users have been inactive for 90 days or more.")
    return {"status": "warning" if count else "ok", "count": count, "finding": finding,
            "detailsTool": "find_inactive_users", "complete": True}


def _check_forwarding(backend) -> dict:
    rows, complete = _forwarding_findings(backend)
    enabled = len({row["userPrincipalName"] for row in rows if row["isEnabled"]})
    disabled_only = len({row["userPrincipalName"] for row in rows}) - enabled
    sentences = []
    if enabled:
        sentences.append(f"{_plural(enabled, 'mailbox', 'mailboxes')} "
                         f"{'forwards' if enabled == 1 else 'forward'} mail outside the company.")
    if disabled_only:
        sentences.append("1 mailbox has only a disabled external forwarding rule." if disabled_only == 1
                         else f"{disabled_only} mailboxes have only disabled external forwarding rules.")
    finding = " ".join(sentences) or "No inbox rules forward mail outside the company."
    return {"status": "warning" if rows else "ok", "count": enabled + disabled_only, "finding": finding,
            "detailsTool": "list_external_forwarding_rules", "complete": complete}


def _check_admins(backend) -> dict:
    rows, complete, global_admin_count = _privileged_findings(backend)
    users = [row for row in rows if row["principalType"] == "user"]
    no_mfa = sum(1 for row in users if row["isMfaRegistered"] is False)
    unknown = sum(1 for row in users if row["isMfaRegistered"] is None)
    sentences = []
    if no_mfa:
        sentences.append(f"{_plural(no_mfa, 'admin')} {'has' if no_mfa == 1 else 'have'} no MFA registered.")
    if unknown:
        sentences.append(f"MFA status is unknown for {_plural(unknown, 'admin')}.")
    global_note = _global_admin_note(global_admin_count)
    if global_note:
        sentences.append(global_note)
    finding = " ".join(sentences) or (
        f"All {_plural(len(users), 'admin user')} have MFA registered; {global_admin_count} Global Administrators."
    )
    return {"status": "warning" if sentences else "ok", "count": no_mfa + unknown, "finding": finding,
            "detailsTool": "list_privileged_users", "complete": complete}


def _check_licensed_disabled(backend) -> dict:
    rows, complete, licenses_held = _licensed_disabled_findings(backend)
    finding = (f"{_plural(len(rows), 'disabled account')} still {'holds' if len(rows) == 1 else 'hold'} "
               f"{_plural(licenses_held, 'license')}." if rows else "No disabled accounts hold licenses.")
    return {"status": "warning" if rows else "ok", "count": len(rows), "finding": finding,
            "detailsTool": "find_licensed_disabled_users", "complete": complete}


def _check_conditional_access(backend) -> dict:
    summary = _conditional_access_findings(backend)
    sentences = []
    if not (summary["securityDefaultsEnabled"] or summary["mfaRequiredForAllUsers"]):
        sentences.append("Nothing requires MFA for all users.")
    if not summary["legacyAuthBlocked"]:
        sentences.append("Legacy authentication is not blocked"
                         + (" (the blocking policy is report-only)." if summary["legacyAuthBlockReportOnly"] else "."))
    finding = " ".join(sentences) or "MFA is required for all users and legacy authentication is blocked."
    return {"status": "warning" if sentences else "ok", "count": len(sentences), "finding": finding,
            "detailsTool": "conditional_access_summary", "complete": summary["complete"]}


def _check_app_consents(backend) -> dict:
    rows, complete = _risky_consent_findings(backend)
    unverified = sum(1 for row in rows if row["verifiedPublisher"] is None)
    if rows:
        finding = f"{_plural(len(rows), 'third-party app')} can access mail, files, contacts or the directory"
        if unverified == len(rows):
            finding += "; none from a verified publisher." if unverified > 1 else ", from an unverified publisher."
        elif unverified:
            finding += f"; {unverified} from unverified publishers." if unverified > 1 else "; 1 from an unverified publisher."
        else:
            finding += "."
    else:
        finding = "No third-party apps hold risky delegated permissions."
    return {"status": "warning" if rows else "ok", "count": len(rows), "finding": finding,
            "detailsTool": "list_risky_app_consents", "complete": complete}


def _check_devices(backend) -> dict:
    rows, complete = _device_findings(backend, 30)
    stale = sum(1 for row in rows if "stale" in row["reasons"])
    noncompliant = sum(1 for row in rows if "noncompliant" in row["reasons"])
    if rows:
        finding = (f"{_plural(len(rows), 'device')} {'needs' if len(rows) == 1 else 'need'} attention: "
                   f"{stale} not synced in 30 days, {noncompliant} noncompliant.")
    else:
        finding = "Every managed device has synced in the last 30 days and is compliant."
    return {"status": "warning" if rows else "ok", "count": len(rows), "finding": finding,
            "detailsTool": "find_device_risks", "complete": complete}


HEALTH_CHECKS = [
    ("Users without MFA", _check_mfa),
    ("Admin accounts", _check_admins),
    ("External mail forwarding", _check_forwarding),
    ("Risky app consents", _check_app_consents),
    ("Conditional Access", _check_conditional_access),
    ("Device risks (30 days)", _check_devices),
    ("Inactive users (90 days)", _check_inactive),
    ("Licenses on disabled accounts", _check_licensed_disabled),
]
STATUS_ORDER = {"warning": 0, "unavailable": 1, "ok": 2}


# ---- Tools ----


@mcp.tool(annotations=READ_ONLY)
@audited
def get_user(upn: str) -> dict:
    """Look up one Microsoft 365 user by their sign-in email address (UPN).

    Use this when asked about a specific person, for example
    "tell me about jane@contoso.com". Returns their name, whether the account
    is enabled, job title, department, group names, admin roles, and license
    SKUs. Groups and roles include ones that come through another group.
    membershipsComplete is false if there were too many to read them all.
    An admin role shown as null is one this app can't read the name of.
    Read-only. Never returns phone numbers or addresses.
    """
    upn = _clean_upn(upn)
    record = get_backend().get_user(upn)
    if record is None:
        return {"found": False, "message": f"No user found with UPN {upn}."}
    user = trim(record["user"], USER_FIELDS)
    user["groups"] = [group["displayName"] for group in record["groups"]]
    user["adminRoles"] = [role.get("displayName") for role in record["roles"]]
    user["membershipsComplete"] = record["complete"]
    user["licenses"] = [license["skuPartNumber"] for license in record["licenses"]]
    return {"found": True, "user": user}


@mcp.tool(annotations=READ_ONLY)
@audited
def user_security_check(upn: str) -> dict:
    """Check one person for the signs of a break-in: outside mail forwarding, and no MFA.

    Use this before unblocking someone, or for questions like "is jane's mail
    being forwarded?". It reads only this person's rules, so it works for
    blocked accounts and is quick in a large tenant. The tenant-wide tools skip
    blocked accounts.

    Returns isMfaRegistered (true, false, or null when Microsoft's report doesn't
    list them: it leaves out blocked and brand-new accounts) and
    externalForwarding, one row per inbox rule that sends mail outside the
    company. externalForwarding is null if the rules couldn't be read, which is
    not the same as having none. couldNotCheck says what failed and why.

    Limits: forwarding set on the mailbox itself by an admin isn't visible to
    Graph. Needs MailboxSettings.Read, Organization.Read.All and
    AuditLog.Read.All; the MFA part needs an Entra ID P1 license. Read-only.
    """
    backend = get_backend()
    user = _require_user(backend, upn)
    if user is None:
        return {"found": False, "message": f"No user found with UPN {upn}."}
    result = {"found": True, "userPrincipalName": user["userPrincipalName"], "accountEnabled": user["accountEnabled"],
              "isMfaRegistered": None, "externalForwarding": None, "couldNotCheck": []}
    try:
        result["isMfaRegistered"] = (backend.registration_of(user["id"]) or {}).get("isMfaRegistered")
    except GraphError as error:  # one part failing mustn't hide the other
        result["couldNotCheck"].append({"check": "mfa", "reason": str(error)})
    try:
        internal = {domain["name"].lower() for domain in backend.verified_domains()}
        result["externalForwarding"] = _outside_rules(backend.inbox_rules(user["id"]), internal)
    except GraphError as error:
        result["couldNotCheck"].append({"check": "forwarding", "reason": str(error)})
    if result["isMfaRegistered"] is None:
        add_note(result, "MFA status is unknown: Microsoft's report doesn't list this account. It leaves out blocked and brand-new accounts.")
    return result


@mcp.tool(annotations=READ_ONLY)
@audited
def license_summary() -> dict:
    """Summarize the tenant's Microsoft 365 licenses: owned, assigned, and still available.

    Use this for questions like "how many E3 licenses are left?" or
    "are we out of licenses?". One row per license SKU (for example SPE_E3 is
    Microsoft 365 E3). Read-only.
    """
    rows = []
    for sku in get_backend().subscribed_skus():
        enabled = sku["prepaidUnits"]["enabled"]
        consumed = sku["consumedUnits"]
        rows.append(
            {
                "skuPartNumber": sku["skuPartNumber"],
                "enabled": enabled,
                "consumed": consumed,
                "available": enabled - consumed,
            }
        )
    return cap_rows(rows)


@mcp.tool(annotations=READ_ONLY)
@audited
def list_users_without_mfa() -> dict:
    """List users who have not registered any multifactor authentication (MFA) method.

    Use this for questions like "who isn't set up for MFA?". Returns each
    user's UPN, display name, and registered methods. At most 25 users; the
    result says if there are more.

    The list comes from Microsoft's MFA registration report, which can lag
    behind the directory (in a new tenant, by a day or more). Enabled users the
    report doesn't list are returned separately in unknownUsers (count in
    unknownCount, isMfaRegistered null), never counted as having MFA. When any
    are missing, reportIncomplete is true and an empty or short results list
    does NOT mean everyone has MFA. Read-only. On a real tenant this needs an
    Entra ID P1 license.
    """
    backend = get_backend()
    result = cap_rows(_users_without_mfa_rows(backend))
    missing_users, enabled_count, complete = _mfa_report_gap(backend)
    missing_users = missing_users or []
    result["reportIncomplete"] = bool(missing_users)
    result["unknownCount"] = len(missing_users)
    result["unknownUsers"] = missing_users[: config.MAX_ROWS]
    if missing_users:
        add_note(
            result,
            f"Microsoft's MFA registration report is missing {len(missing_users)} of {enabled_count} "
            "enabled users; results are incomplete. Those users are listed in unknownUsers: they may "
            "have no MFA. In a new tenant the report can take a day or more to fill in.",
        )
        if len(missing_users) > config.MAX_ROWS:
            add_note(result, f"unknownUsers shows the first {config.MAX_ROWS} of {len(missing_users)}.")
    return mark_scan(result, complete)


@mcp.tool(annotations=READ_ONLY)
@audited
def find_inactive_users(days: int = 90) -> dict:
    """Find users who have not signed in for at least `days` days (default 90).

    Use this for questions like "who hasn't signed in for 90 days?" or
    "which accounts look stale?". Returns display name, UPN, and last sign-in
    time. Users who have never signed in are not included. At most 25 users;
    the result says if there are more. Read-only. On a real tenant this needs
    an Entra ID P1 license.
    """
    return cap_rows(_inactive_user_rows(get_backend(), days))


@mcp.tool(annotations=READ_ONLY)
@audited
def list_external_forwarding_rules() -> dict:
    """Find inbox rules that auto-forward or redirect mail outside the company.

    Use this for questions like "is anyone forwarding company mail to a personal
    address?". An unexpected external forwarding rule is the most common sign of
    a compromised mailbox. Checks every enabled user's inbox rules and compares
    each recipient's domain with the tenant's verified domains.

    Returns one row per rule and action: UPN, display name, rule name, whether
    the rule is enabled, the action (forwardTo, redirectTo or
    forwardAsAttachmentTo), and only the external recipients. Enabled rules come
    first. Disabled rules are listed too, since someone could turn them back on.
    Rules that forward only to internal addresses are not listed. At most 25
    rows. scanComplete is false if the tenant has more users than one scan reads.

    Limits: this sees inbox rules only. Mailbox-level forwarding (set with
    Set-Mailbox -ForwardingSmtpAddress) is not visible through Microsoft Graph
    and needs Exchange Online PowerShell. Users without a mailbox are skipped.
    Needs the MailboxSettings.Read permission and Exchange Online mailboxes.
    Read-only.
    """
    rows, complete = _forwarding_findings(get_backend())
    return mark_scan(cap_rows(rows), complete)


@mcp.tool(annotations=READ_ONLY)
@audited
def list_privileged_users() -> dict:
    """List everyone who holds an admin role in Entra ID, and whether each admin has MFA.

    Use this for questions like "who are our admins?" or "do all our admins
    have MFA?". Returns one row per account: UPN, display name, principalType
    (user, servicePrincipal or group), the names of every role it holds, and
    isMfaRegistered (true, false, or null when it isn't a user or Microsoft's
    report doesn't list it). Admins without MFA come first, then whoever holds
    the most roles. Also returns globalAdminCount, with a note if there are five
    or more Global Administrators, or only one. reportIncomplete is true when
    Microsoft's MFA report doesn't list some admin users yet, so their MFA
    status is unknown.

    Limits: shows active role assignments only. Roles someone is merely eligible
    for through Privileged Identity Management (PIM) are not shown. When a group
    holds a role, the group is listed, not its members. At most 25 rows.
    Needs the RoleManagement.Read.Directory and AuditLog.Read.All permissions;
    the MFA status needs an Entra ID P1 license. Read-only.
    """
    rows, complete, global_admin_count = _privileged_findings(get_backend())
    result = cap_rows(rows)
    result["globalAdminCount"] = global_admin_count
    note = _global_admin_note(global_admin_count)
    if note:
        add_note(result, note)
    unknown = sum(1 for row in rows if row["principalType"] == "user" and row["isMfaRegistered"] is None)
    result["reportIncomplete"] = bool(unknown)
    if unknown:
        add_note(
            result,
            f"MFA status is unknown for {unknown} admin user(s): Microsoft's MFA registration report "
            "doesn't list them yet. Treat them as possibly without MFA.",
        )
    return mark_scan(result, complete)


@mcp.tool(annotations=READ_ONLY)
@audited
def find_licensed_disabled_users() -> dict:
    """Find disabled accounts that still have Microsoft 365 licenses assigned.

    Use this for questions like "are we paying for licenses on accounts that
    are turned off?" or as an offboarding cleanup check. A disabled account
    can't sign in, but its licenses are still assigned and still billed.

    Returns one row per disabled account that holds a license: UPN, display
    name, and license part numbers (for example SPE_E3 is Microsoft 365 E3; an
    unrecognized license shows as its raw ID). Also returns licensesHeld, the
    total number of licenses on disabled accounts across all of them, even when
    the list itself is cut to 25 rows. scanComplete is false if the tenant has
    more disabled accounts than one scan reads.

    PowerShell comparison: Get-MgUser -Filter "accountEnabled eq false" with
    assignedLicenses, then matching skuIds against Get-MgSubscribedSku.
    Needs the User.Read.All and Organization.Read.All permissions. No premium
    license needed. Read-only.
    """
    rows, complete, licenses_held = _licensed_disabled_findings(get_backend())
    result = cap_rows(rows)
    result["licensesHeld"] = licenses_held
    return mark_scan(result, complete)


def startup_message() -> str:
    """One line saying which tenant the server is about to answer from."""
    if config.MODE == "graph":
        return f"m365-admin-mcp: mode=graph, signed in to tenant {config.TENANT_ID}, tenant lock and permission check passed"
    return "m365-admin-mcp: mode=mock, using the fake tenant in mock_users.json"


@mcp.tool(annotations=READ_ONLY)
@audited
def conditional_access_summary() -> dict:
    """Check whether Conditional Access actually enforces MFA and blocks legacy sign-in.

    Use this for questions like "is MFA enforced for everyone?", "are we
    blocking legacy authentication?" or "what Conditional Access policies do
    we have?". Returns one row per policy: name, state (enabled, disabled, or
    enabledForReportingButNotEnforced, which means report-only), required grant
    controls (for example mfa or block), whether it targets all users, and how
    many users, groups and roles it excludes. Enforced policies come first.

    Also returns tenant-wide flags:
    - securityDefaultsEnabled: Microsoft's baseline settings, which require MFA on their own.
    - mfaRequiredForAllUsers: an enforced policy requires MFA (or an
      authentication strength) for all users, all apps and all clients.
    - legacyAuthBlocked: security defaults are on, or an enforced policy blocks
      Exchange ActiveSync and other legacy clients for all users and apps.
    - reportOnlyCount: policies that only log what they would do.
    Report-only policies never count as enforcing. A note explains when nothing
    requires MFA for everyone, or when the legacy-auth block is report-only.

    PowerShell comparison: Get-MgIdentityConditionalAccessPolicy.
    Needs the Policy.Read.All permission and an Entra ID P1 license. Read-only.
    """
    summary = _conditional_access_findings(get_backend())
    result = cap_rows(summary["rows"])
    for flag in ("securityDefaultsEnabled", "mfaRequiredForAllUsers", "legacyAuthBlocked", "reportOnlyCount"):
        result[flag] = summary[flag]
    if not (summary["securityDefaultsEnabled"] or summary["mfaRequiredForAllUsers"]):
        add_note(result, "Nothing in this tenant requires MFA for all users.")
    if summary["legacyAuthBlockReportOnly"] and not summary["legacyAuthBlocked"]:
        add_note(
            result,
            "A policy that would block legacy authentication is report-only, so legacy sign-in is not blocked.",
        )
    return mark_scan(result, summary["complete"])


@mcp.tool(annotations=READ_ONLY)
@audited
def list_risky_app_consents() -> dict:
    """Find third-party apps that have been given delegated access to mail, files, contacts, or the directory.

    Use this for questions like "has anyone given an app access to our mail?"
    or "which third-party apps can read our files?". Consent phishing, tricking
    a user into approving an app, is a common way into a mailbox.

    Checks every delegated permission grant (user consents and admin consents),
    skips apps owned by Microsoft, and keeps apps holding at least one risky
    scope: Mail.Read, Mail.ReadWrite, Mail.Send, MailboxSettings.ReadWrite,
    Files.Read.All, Files.ReadWrite.All, Sites.Read.All, Sites.ReadWrite.All,
    Contacts.Read, Directory.ReadWrite.All, User.ReadWrite.All, or
    full_access_as_user.

    Returns one row per app: app name, verified publisher name (null when the
    publisher isn't verified by Microsoft), consentScope ("whole organization"
    for an admin consent, otherwise "N users"), and the risky scopes. Apps
    from unverified publishers come first, then whole-organization grants.

    Limits: covers delegated permissions only. Application permissions granted
    to apps (appRoleAssignments) are not checked. At most 25 rows.
    PowerShell comparison: Get-MgOauth2PermissionGrant plus Get-MgServicePrincipal.
    Needs DelegatedPermissionGrant.Read.All and Application.Read.All. Read-only.
    """
    rows, complete = _risky_consent_findings(get_backend())
    return mark_scan(cap_rows(rows), complete)


@mcp.tool(annotations=READ_ONLY)
@audited
def find_device_risks(days: int = 30) -> dict:
    """Find Intune-managed devices that have stopped checking in or are out of compliance.

    Use this for questions like "which devices haven't checked in?", "which
    laptops are noncompliant?" or "any devices we've lost track of?".
    A device is listed if its last Intune sync was at least `days` days ago
    (default 30, between 1 and 365), reason "stale", or Intune marks it
    noncompliant, reason "noncompliant". It can have both.

    Returns device name, the user's UPN, operating system and version,
    compliance state, last sync time, and reasons. Oldest sync first. Never
    returns serial numbers or hardware IDs. At most 25 rows. scanComplete is
    false if the tenant has more devices than one scan reads.

    PowerShell comparison: Get-MgDeviceManagementManagedDevice.
    Needs the DeviceManagementManagedDevices.Read.All permission and a
    Microsoft Intune license in the tenant. Read-only.
    """
    rows, complete = _device_findings(get_backend(), days)
    return mark_scan(cap_rows(rows), complete)


@mcp.tool(annotations=READ_ONLY)
@audited
def recent_sign_ins(upn: str, days: int = 7) -> dict:
    """Show one person's recent sign-ins and why any of them failed.

    Use this for questions like "why can't jane sign in?" or "is something
    still using her old password?". Covers the last `days` days (default 7,
    between 1 and 30). Newest first, at most 25 rows.

    Each row has the time, app, client type, result (success, failed,
    interrupted or unknown), Microsoft's error code and reason, and the
    Conditional Access result. "interrupted" means Microsoft asked for one more
    step, such as MFA. Common codes: 50126 wrong password, 50053 locked out,
    50055 password expired, 50057 account disabled, 53003 blocked by
    Conditional Access, 53000 device not compliant, 500121 MFA not completed.

    failedCount counts the failures in the rows shown. lastResult is the
    newest result, so an old failure followed by a success isn't mistaken for a
    current problem. It is null when there are no sign-ins, which is not
    proof that sign-in works.

    Limits: interactive sign-ins only. Background sign-ins from an app that is
    already signed in are not shown. Never returns IP addresses or locations.
    Needs the AuditLog.Read.All permission and an Entra ID P1 license. Read-only.
    """
    if not 1 <= days <= 30:
        raise ValueError("days must be between 1 and 30.")
    backend = get_backend()
    user = _require_user(backend, upn)
    if user is None:
        return {"found": False, "message": f"No user found with UPN {upn}."}
    now = getattr(backend, "now", None) or datetime.now(timezone.utc)
    rows = [_sign_in_row(event) for event in backend.recent_sign_ins(user["id"], now - timedelta(days=days))]
    rows.sort(key=lambda row: row["time"] or "", reverse=True)  # lastResult depends on this order
    result = {"found": True, **cap_rows(rows)}
    result["failedCount"] = sum(1 for row in result["results"] if row["result"] == "failed")
    result["lastResult"] = rows[0]["result"] if rows else None
    if not rows:
        add_note(result, f"No interactive sign-ins in the last {days} days. That doesn't show whether sign-in works.")
    return result


@mcp.tool(annotations=READ_ONLY)
@audited
def mailbox_status(upn: str) -> dict:
    """Check whether one person has a mailbox and whether it is full.

    Use this for questions like "is jane's mailbox full?" or "why is mail to
    him bouncing?". Returns hasMailbox, mailboxType (user, shared and so on),
    state, usedGB, sendLimitGB and reportDate.

    state is one of:
    - ok
    - warning: close to the limit
    - cannotSend: too full to send
    - cannotSendOrReceive: too full to send, and incoming mail bounces
    - unknown: the size couldn't be read. Never treat this as ok.

    Limits: sizes come from Microsoft's usage report, which is usually a day or
    two old, so a mailbox that filled up or was cleaned out today can look
    wrong. reportIncomplete is true when the report doesn't list this person.
    That happens with a new mailbox, or when the tenant hides names in reports.
    Needs the MailboxSettings.Read and Reports.Read.All permissions. Read-only.
    """
    backend = get_backend()
    user = _require_user(backend, upn)
    if user is None:
        return {"found": False, "message": f"No user found with UPN {upn}."}
    settings = backend.mailbox_settings(user["id"])
    if settings is None:
        return {"found": True, "hasMailbox": False, "state": None, "reportIncomplete": False,
                "note": "This person has no Exchange Online mailbox. It may be missing a license, or be on-premises."}

    report = backend.mailbox_usage()
    row = next(
        (row for row in report
         if (row.get("User Principal Name") or "").lower() == user["userPrincipalName"].lower()
         and (row.get("Is Deleted") or "").lower() != "true"),
        None,
    )
    result = {
        "found": True,
        "hasMailbox": True,
        "mailboxType": settings.get("userPurpose"),
        "state": _mailbox_state(row) if row else "unknown",
        "usedGB": None,
        "sendLimitGB": None,
        "reportDate": row.get("Report Refresh Date") if row else None,
        "reportIncomplete": row is None,
    }
    now = getattr(backend, "now", None) or datetime.now(timezone.utc)
    if row and _days_old(row.get("Report Refresh Date"), now) > 7:
        result["state"], result["reportIncomplete"] = "unknown", True
        add_note(result, "Microsoft's usage report is more than a week old, so the current size is unknown.")
    if row:
        for field, column in (("usedGB", "Storage Used (Byte)"), ("sendLimitGB", "Prohibit Send Quota (Byte)")):
            size = _bytes(row, column)
            result[field] = None if size is None else round(size / GIGABYTE, 1)
    elif report and not any("@" in (line.get("User Principal Name") or "") for line in report):
        add_note(result, "This tenant hides names in usage reports, so nobody can be matched. An admin can change "
                         "that in the Microsoft 365 admin center under Settings, Org settings, Reports.")
    else:
        add_note(result, "Microsoft's usage report doesn't list this mailbox yet. Its size is unknown.")
    return result


@mcp.tool(annotations=READ_ONLY)
@audited
def service_health() -> dict:
    """Check whether Microsoft 365 itself has a problem right now.

    Use this for questions like "is Outlook down?" or "is it just us?". Lists
    only services that aren't working normally or have an open issue: service
    name, status, and each open issue's ID, title, type and start time. Also
    returns servicesChecked and checkedServices, the names of what was checked.
    An "advisory" is minor and often affects few people. An "incident" is a
    real outage. A service can be working normally and still have an advisory.

    An empty list with servicesChecked above zero means Microsoft reports no
    problems. If servicesChecked is zero, reportIncomplete is true and the
    answer is unknown, not healthy.

    Limits: Microsoft can take a while to post a new problem, so a clear result
    early in an outage isn't proof. A listed issue may not affect everyone.
    Needs the ServiceHealth.Read.All permission. Read-only.
    """
    services, complete = get_backend().service_health()
    result = cap_rows(_service_problems(services))
    result["servicesChecked"] = len(services)
    result["checkedServices"] = [service.get("service") for service in services][: config.MAX_ROWS]
    result["reportIncomplete"] = not services
    if not services:
        add_note(result, "Microsoft returned no services, so their health is unknown.")
    return mark_scan(result, complete)


@mcp.tool(annotations=READ_ONLY)
@audited
def tenant_health_report() -> dict:
    """Give a one-page security overview of the Microsoft 365 tenant.

    Use this for questions like "give me a security overview of this tenant"
    or "what should I fix first?". Runs eight checks: users without MFA, admin
    accounts, external mail forwarding, risky third-party app consents,
    Conditional Access, Intune devices that are stale (30 days) or
    noncompliant, users inactive for 90 days, and licenses on disabled accounts.

    Returns one row per check: check name, status (warning, unavailable, or
    ok), a count, one plain-English finding, and detailsTool, the tool to run
    for the full list. Warnings come first. This report gives counts only, never
    names; follow up with detailsTool for specifics.

    A check that can't run (for example, the tenant lacks Entra ID P1, or a
    permission is missing) is marked unavailable with the reason, and the other
    checks still run. Each check needs the same permissions and licenses as its
    detailsTool. Read-only. The whole report is one entry in the audit log.
    """
    backend = get_backend()
    rows, complete = [], True
    for name, check in HEALTH_CHECKS:
        try:
            outcome = check(backend)
        except GraphError as error:
            outcome = {"status": "unavailable", "count": 0, "finding": str(error),
                       "detailsTool": None, "complete": True}
        complete = complete and outcome.pop("complete")
        rows.append({"check": name, **outcome})
    rows.sort(key=lambda row: STATUS_ORDER[row["status"]])
    result = cap_rows(rows)
    counts = {status: sum(1 for row in rows if row["status"] == status) for status in STATUS_ORDER}
    result["summary"] = f"{counts['warning']} warnings, {counts['unavailable']} unavailable, {counts['ok']} ok."
    return mark_scan(result, complete)


if __name__ == "__main__":
    import sys

    # Connect first, so a bad .env, the tenant lock, or a write permission stops
    # the server before it starts. Errors and status go to stderr: stdout is
    # reserved for talking to Claude over stdio.
    try:
        get_backend()
    except Exception as error:
        print(f"m365-admin-mcp: not starting. {error}", file=sys.stderr)
        sys.exit(1)
    print(startup_message(), file=sys.stderr)
    try:
        mcp.run()  # stdio: talks to Claude through this program's input and output
    except KeyboardInterrupt:
        print("m365-admin-mcp: stopped.", file=sys.stderr)
