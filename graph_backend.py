"""The real Microsoft 365 tenant, used when MODE=graph.

This backend answers the same questions as mock_backend.py, but by
calling Microsoft Graph. PowerShell comparison: __init__ is Connect-MgGraph
(sign in as the app registration), and each method below is one
Invoke-MgGraphRequest -Method GET. There is no POST, PATCH or DELETE anywhere
in this file: it can only read.
"""

import base64
import csv
import io
import json
import logging
import re
import time
from datetime import datetime
from urllib.parse import quote

import httpx
import msal

import config
from errors import GraphError  # noqa: F401  (re-exported: tests import it from here)

# httpx logs every address it calls. A report download link works for anyone who
# has it, and other addresses hold user IDs, so keep them out of the console.
logging.getLogger("httpx").setLevel(logging.WARNING)

GRAPH = "https://graph.microsoft.com/v1.0"
GUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


def _claims(token: str) -> dict:
    """Decode the middle part of an access token into a dict of claims.

    A token is three base64 chunks joined by dots; the middle one is JSON. We
    only read it. Checking the token's signature is Microsoft's job when we
    present the token to Graph.
    """
    middle = token.split(".")[1]
    middle += "=" * (-len(middle) % 4)  # base64 needs its length padded to a multiple of 4
    return json.loads(base64.urlsafe_b64decode(middle))


def tenant_of(token: str) -> str:
    """Read which tenant issued an access token (its "tid" claim)."""
    return _claims(token).get("tid", "")


def roles_of(token: str) -> list[str]:
    """Read the application permissions an access token carries (its "roles" claim).

    An app that has no admin-consented permissions yet gets a token with no
    "roles" claim at all, so that case is an empty list.
    """
    return _claims(token).get("roles", [])


def admin_roles_of(token: str) -> list[str]:
    """Read the Entra roles the app itself holds (the "wids" claim), as template IDs."""
    return _claims(token).get("wids") or []


def retry_after_seconds(response: httpx.Response) -> int:
    """How long Graph asked us to wait after a 429, from its Retry-After header.

    Graph sends a number of seconds. If the header is missing or isn't a plain
    number, wait 5 seconds. Never wait more than 30, so a tool call can't hang.
    """
    value = response.headers.get("Retry-After", "")
    seconds = int(value) if value.strip().isdigit() else 5
    return min(seconds, 30)


def error_code(response: httpx.Response) -> str:
    """Graph's short error code, such as "UnknownError".

    Not the whole message: it can hold IDs or addresses that the tools never share.
    """
    try:
        code = str(response.json()["error"]["code"])
    except (ValueError, KeyError, TypeError):
        return "no details given"
    return code if re.fullmatch(r"[\w.]{1,80}", code) else "no details given"


class GraphBackend:
    """Reads users, licenses and sign-in reports from Microsoft Graph."""

    def __init__(self, http_client: httpx.Client | None = None, get_token=None, sleep=time.sleep):
        """Sign in as the app registration and prove we are in the right tenant.

        The arguments exist so tests can plug in a fake network, a fake token,
        and a sleep that doesn't really wait. In normal use all are left alone.
        """
        self._sleep = sleep
        if not config.TENANT_ID:
            raise GraphError(
                "MODE=graph but TENANT_ID is empty. Put TENANT_ID, CLIENT_ID and CLIENT_SECRET in a file named "
                "exactly .env in the project folder (not .env.example)."
            )
        if not GUID.match(config.TENANT_ID):
            raise GraphError("TENANT_ID in .env must be the tenant's ID (a GUID), not a domain name.")
        if get_token is None:
            if not (config.CLIENT_ID and config.CLIENT_SECRET):
                raise GraphError("MODE=graph needs TENANT_ID, CLIENT_ID and CLIENT_SECRET in .env.")
            self._app = msal.ConfidentialClientApplication(
                config.CLIENT_ID,
                authority=f"https://login.microsoftonline.com/{config.TENANT_ID}",
                client_credential=config.CLIENT_SECRET,
            )
        self._get_token = get_token or self._token_from_microsoft
        self._http = http_client or httpx.Client(timeout=30)
        self._token()  # fail now, at startup, if sign-in or the tenant lock fails

    def _token_from_microsoft(self) -> str:
        """Ask Microsoft for an access token (client credentials flow).

        msal keeps the token in memory and only fetches a new one when the old
        one is about to expire, so calling this before every request is cheap.
        """
        result = self._app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
        if "access_token" not in result:
            raise GraphError(f"Could not sign in to Microsoft: {result.get('error_description', result)}")
        return result["access_token"]

    def _token(self) -> str:
        """Get a token, then enforce the tenant lock and the read-only permission list on it.

        This runs before every request, so a write permission added to the app
        registration while the server is running is caught as soon as msal
        fetches a new token.
        """
        token = self._get_token()
        actual = tenant_of(token)
        if actual.lower() != config.TENANT_ID.lower():
            raise GraphError(
                f"Tenant lock: the token is for tenant {actual}, but .env allows only {config.TENANT_ID}. Refusing to run."
            )
        for role in roles_of(token):
            if role not in config.ALLOWED_ROLES:
                raise GraphError(
                    f"The app registration has permission {role}, which this read-only server does not allow. "
                    "Remove it in Entra and restart."
                )
        for role in admin_roles_of(token):
            if name := config.WRITE_ROLES.get(str(role).lower()):
                raise GraphError(
                    f"The app registration holds the Entra role {name}, which can make changes. "
                    "This server only reads. Remove the role in Entra and restart."
                )
        return token

    def _get(self, url: str, params: dict | None, needs: str) -> dict | None:
        """Send one GET to Graph and return its JSON, or None for a 404."""
        response = self._send(url, params, needs)
        if response is None:
            return None
        if response.status_code != 200:
            raise GraphError("Microsoft Graph sent an unexpected redirect. Try again.")
        return response.json()

    def _send(self, url: str, params: dict | None, needs: str) -> httpx.Response | None:
        """Send one GET to Graph and turn failures into plain messages.

        `needs` is the permission this call relies on, so a 403 can name it.
        Returns None for a 404 (the thing asked for does not exist).
        On a 429 (throttled) it waits as long as Graph asks, then tries once more.
        """
        if not url.startswith("https://graph.microsoft.com/"):  # a next-page link comes from the answer, and our token goes with it
            raise GraphError("Microsoft Graph sent a next-page link to another site. Refusing to follow it.")
        response = self._http.get(url, params=params, headers={"Authorization": f"Bearer {self._token()}"})
        if response.status_code == 429:
            self._sleep(retry_after_seconds(response))
            response = self._http.get(url, params=params, headers={"Authorization": f"Bearer {self._token()}"})
        if response.status_code in (200, 302):  # 302: a usage report, handled by _get_report
            return response
        if response.status_code == 404:
            return None
        if "premium license" in response.text or "NonPremiumTenant" in response.text:
            raise GraphError(
                "This tool needs an Entra ID P1 (or higher) license in the tenant. "
                "Microsoft only provides sign-in and MFA registration data to premium tenants."
            )
        # Seen live on the test tenant: Intune calls return 400 BadRequest
        # "Request not applicable to target tenant." while Intune is still being
        # set up, even with Intune licenses. A tenant with no Intune license at
        # all may send the same thing, and nothing in the response tells the two
        # apart, so the message covers both instead of claiming a missing license.
        if response.status_code == 400 and "not applicable to target tenant" in response.text:
            raise GraphError(
                "Intune isn't set up in this tenant yet. If the tenant has Intune licenses (included in "
                "Microsoft 365 Business Premium, E3 and E5), open the Intune admin center once and allow a "
                "few hours for Microsoft to finish setting it up."
            )
        if response.status_code == 403:
            raise GraphError(
                f"Microsoft Graph refused this call (403). The app registration is missing the application "
                f"permission {needs}, or admin consent has not been granted for it."
            )
        if response.status_code == 401:
            raise GraphError("Microsoft Graph rejected the token (401). Check CLIENT_ID and CLIENT_SECRET in .env.")
        if response.status_code == 429:
            raise GraphError("Microsoft Graph is still throttling requests (429) after one retry. Wait a minute and try again.")
        raise GraphError(f"Microsoft Graph returned an error ({response.status_code}): {error_code(response)}")

    def _get_report(self, path: str, needs: str) -> list[dict]:
        """Download a usage report. These come as a CSV file, not JSON.

        Graph answers with a redirect to a short-lived download link. That link
        works on its own, so our access token is not sent to it.
        PowerShell comparison: Import-Csv on the file the cmdlet saves.
        """
        response = self._send(f"{GRAPH}{path}", None, needs)
        if response is None:
            return []
        if response.status_code == 302:
            link = response.headers.get("Location", "")
            if not link.startswith("https://"):
                raise GraphError("Microsoft Graph sent a report download link that isn't https. Refusing to follow it.")
            response = self._http.get(link)
            if response.status_code != 200:
                raise GraphError(f"The usage report download failed ({response.status_code}). Try again.")
        return list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"))))

    def _get_rows(self, path: str, params: dict | None, needs: str) -> list[dict]:
        """Collect rows from a list endpoint, following Graph's paging.

        Graph sends big lists one page at a time, with an @odata.nextLink URL
        pointing at the next page. We stop one row past the cap: enough for the
        tool to say "truncated" without downloading the whole directory.
        """
        enough = config.MAX_ROWS + 1
        rows: list[dict] = []
        url, page_params = f"{GRAPH}{path}", params
        while url and len(rows) < enough:
            page = self._get(url, page_params, needs) or {}
            rows.extend(page.get("value", []))
            url, page_params = page.get("@odata.nextLink"), None  # the next link already includes the query
        return rows[:enough]

    def _get_all(self, path: str, params: dict | None, needs: str) -> tuple[list[dict], bool]:
        """Read a whole collection, following paging, up to config.MAX_SCAN objects.

        Use this when a tool has to look at everything and filter it in Python,
        not just list the first few. Returns (rows, complete). `complete` is
        False if we stopped at the limit, so the tool can say the answer may be
        partial. PowerShell comparison: Get-MgUser -All, but with a ceiling.
        """
        rows: list[dict] = []
        url, page_params = f"{GRAPH}{path}", params
        while url and len(rows) < config.MAX_SCAN:
            page = self._get(url, page_params, needs) or {}
            rows.extend(page.get("value", []))
            url, page_params = page.get("@odata.nextLink"), None
        # Complete only if Graph had no more pages and we didn't read past the limit.
        complete = url is None and len(rows) <= config.MAX_SCAN
        return rows[: config.MAX_SCAN], complete

    def get_user(self, upn: str) -> dict | None:
        """Fetch one user, then everything they're in and their licenses. Three kinds of GET.

        transitiveMemberOf includes groups inside groups, and admin roles held
        through a group. Every page is read: a list that stopped early would
        make an admin look like an ordinary user. No query options, because this
        endpoint treats them as advanced queries.
        """
        fields = "id,displayName,userPrincipalName,accountEnabled,jobTitle,department"
        user = self._get(f"{GRAPH}/users/{quote(upn, safe='')}", {"$select": fields}, "User.Read.All")
        if user is None:
            return None
        member_of, complete = self._get_all(f"/users/{user['id']}/transitiveMemberOf", None, "GroupMember.Read.All")
        licenses = self._get_rows(f"/users/{user['id']}/licenseDetails", {"$select": "skuPartNumber"}, "User.Read.All")
        # It lists groups, admin roles and administrative units together.
        groups = [item for item in member_of if item.get("@odata.type") == "#microsoft.graph.group"]
        roles = [item for item in member_of if item.get("@odata.type") == "#microsoft.graph.directoryRole"]
        return {"user": user, "groups": groups, "roles": roles, "licenses": licenses, "complete": complete}

    def registration_of(self, user_id: str) -> dict | None:
        """One person's line in the MFA registration report. None if they aren't in it.

        Microsoft leaves blocked accounts out, and new ones until it catches up,
        so None never means "no MFA".
        """
        answer = self._get(f"{GRAPH}/reports/authenticationMethods/userRegistrationDetails/{user_id}", None, "AuditLog.Read.All")
        # Microsoft's example wraps the answer in "value", which single items don't usually have. Take either.
        return answer["value"] if answer and isinstance(answer.get("value"), dict) else answer

    def subscribed_skus(self) -> list[dict]:
        """Every license the tenant owns.

        Reads the whole list, not just one page past the cap, because tools also
        use it to turn license IDs into names. license_summary still caps its output.
        """
        rows, _complete = self._get_all("/subscribedSkus", None, "Organization.Read.All")
        return rows

    def users_without_mfa(self) -> list[dict]:
        """Users with no MFA method registered, from the registration report."""
        return self._get_rows(
            "/reports/authenticationMethods/userRegistrationDetails",
            {"$filter": "isMfaRegistered eq false"},
            "AuditLog.Read.All",
        )

    def verified_domains(self) -> list[dict]:
        """The tenant's verified domains (contoso.com and so on). Mail to these is internal."""
        org = self._get_rows("/organization", {"$select": "verifiedDomains"}, "Organization.Read.All")
        return org[0].get("verifiedDomains", []) if org else []

    def enabled_users(self) -> tuple[list[dict], bool]:
        """Every enabled user (id, UPN, name), up to MAX_SCAN. Returns (rows, complete)."""
        return self._get_all(
            "/users",
            {"$filter": "accountEnabled eq true", "$select": "id,userPrincipalName,displayName"},
            "User.Read.All",
        )

    def inbox_rules(self, user_id: str) -> list[dict] | None:
        """One user's inbox rules. None if the user has no mailbox (Graph sends 404).

        PowerShell comparison: Get-InboxRule -Mailbox <user>.
        """
        page = self._get(f"{GRAPH}/users/{user_id}/mailFolders/inbox/messageRules", None, "MailboxSettings.Read")
        return None if page is None else page.get("value", [])

    def disabled_users(self) -> tuple[list[dict], bool]:
        """Every disabled account with the licenses assigned to it, up to MAX_SCAN.

        assignedLicenses lists license IDs (skuId), not names; the tool turns
        them into names with subscribed_skus(). PowerShell comparison:
        Get-MgUser -Filter "accountEnabled eq false" -Property assignedLicenses -All.
        """
        return self._get_all(
            "/users",
            {"$filter": "accountEnabled eq false", "$select": "displayName,userPrincipalName,assignedLicenses"},
            "User.Read.All",
        )

    def directory_roles(self) -> tuple[list[dict], bool]:
        """Every admin role that has been used in the tenant (id, name, template ID).

        PowerShell comparison: Get-MgDirectoryRole. Roles nobody has ever held
        don't appear until first assigned, which is fine: they have no members.
        """
        return self._get_all("/directoryRoles", {"$select": "id,displayName,roleTemplateId"},
                             "RoleManagement.Read.Directory")

    def role_members(self, role_id: str) -> tuple[list[dict], bool]:
        """Everyone holding one role: users, service principals or groups.

        A separate call per role instead of $expand=members, because $expand
        returns at most 20 members and would quietly drop admins from a big role.
        PowerShell comparison: Get-MgDirectoryRoleMember.
        """
        return self._get_all(
            f"/directoryRoles/{role_id}/members",
            {"$select": "id,userPrincipalName,displayName"},
            "RoleManagement.Read.Directory",
        )

    def admin_registration_details(self) -> tuple[list[dict], bool]:
        """MFA registration for every user Microsoft counts as an admin."""
        return self._get_all(
            "/reports/authenticationMethods/userRegistrationDetails",
            {"$filter": "isAdmin eq true"},
            "AuditLog.Read.All",
        )

    def managed_devices(self) -> tuple[list[dict], bool]:
        """Every Intune-managed device, up to MAX_SCAN. Returns (rows, complete).

        Filtering happens in Python, not with $filter, because Graph's filter
        support on these fields is unreliable. PowerShell comparison:
        Get-MgDeviceManagementManagedDevice -All.
        """
        return self._get_all(
            "/deviceManagement/managedDevices",
            {"$select": "deviceName,userPrincipalName,operatingSystem,osVersion,complianceState,lastSyncDateTime"},
            "DeviceManagementManagedDevices.Read.All",
        )

    def permission_grants(self) -> tuple[list[dict], bool]:
        """Every delegated permission grant: which app may act as users, with which scopes.

        PowerShell comparison: Get-MgOauth2PermissionGrant -All.
        """
        return self._get_all("/oauth2PermissionGrants", None, "DelegatedPermissionGrant.Read.All")

    def service_principal(self, object_id: str) -> dict | None:
        """The app behind a grant: name, owning tenant, verified publisher. None if it's gone."""
        return self._get(
            f"{GRAPH}/servicePrincipals/{object_id}",
            {"$select": "displayName,appOwnerOrganizationId,verifiedPublisher"},
            "Application.Read.All",
        )

    def conditional_access_policies(self) -> tuple[list[dict], bool]:
        """Every Conditional Access policy, in any state. Returns (rows, complete).

        PowerShell comparison: Get-MgIdentityConditionalAccessPolicy -All.
        Needs Entra ID P1; without it Graph refuses and _get says so.
        """
        return self._get_all("/identity/conditionalAccess/policies", None, "Policy.Read.All")

    def security_defaults(self) -> dict:
        """Whether security defaults (Microsoft's baseline MFA settings) are on."""
        return self._get(f"{GRAPH}/policies/identitySecurityDefaultsEnforcementPolicy", None, "Policy.Read.All") or {}

    def registration_details(self) -> tuple[list[dict], bool]:
        """The whole MFA registration report, every user in it, up to MAX_SCAN.

        Used to spot users the report doesn't list yet. In a new tenant the
        report can stay empty for a day or more.
        """
        return self._get_all("/reports/authenticationMethods/userRegistrationDetails", None, "AuditLog.Read.All")

    def inactive_users(self, cutoff: datetime) -> list[dict]:
        """Users whose last sign-in was on or before `cutoff`."""
        cutoff_text = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
        return self._get_rows(
            "/users",
            {
                "$filter": f"signInActivity/lastSignInDateTime le {cutoff_text}",
                "$select": "displayName,userPrincipalName,signInActivity",
            },
            "User.Read.All and AuditLog.Read.All",
        )

    def recent_sign_ins(self, user_id: str, since: datetime) -> list[dict]:
        """One user's interactive sign-ins since a date, newest first.

        PowerShell comparison: Get-MgAuditLogSignIn -Filter "userId eq '...'".
        """
        since_text = since.strftime("%Y-%m-%dT%H:%M:%SZ")
        return self._get_rows(
            "/auditLogs/signIns",
            {"$filter": f"userId eq '{user_id}' and createdDateTime ge {since_text}"},
            "AuditLog.Read.All",
        )

    def mailbox_settings(self, user_id: str) -> dict | None:
        """One mailbox's settings, for its type. None if the user has no mailbox."""
        return self._get(f"{GRAPH}/users/{user_id}/mailboxSettings", None, "MailboxSettings.Read")

    def mailbox_usage(self) -> list[dict]:
        """The mailbox usage report: size and limits for every mailbox, a day or two old.

        PowerShell comparison: Get-MgReportMailboxUsageDetail -Period D7.
        """
        return self._get_report("/reports/getMailboxUsageDetail(period='D7')", "Reports.Read.All")

    def service_health(self) -> tuple[list[dict], bool]:
        """The status of every Microsoft 365 service, with its issues.

        PowerShell comparison: Get-MgServiceAnnouncementHealthOverview -ExpandProperty issues.
        """
        return self._get_all("/admin/serviceAnnouncement/healthOverviews", {"$expand": "issues"},
                             "ServiceHealth.Read.All")
