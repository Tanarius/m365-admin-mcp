"""The fake Microsoft 365 tenant, used when MODE=mock.

A "backend" is the part that fetches data. This one reads mock_users.json and
hands data back in the same shape Microsoft Graph uses, including fields the
tools are NOT allowed to share. That way the trimming in server.py is tested
for real, and swapping in the Graph backend later changes nothing above it.
"""

import json
from datetime import datetime, timedelta, timezone

import config


class MockBackend:
    """Answers the same questions as the Graph backend, from a JSON file."""

    def __init__(self, now: datetime | None = None):
        """Load the fake tenant. `now` lets tests freeze the clock."""
        self.now = now or datetime.now(timezone.utc)
        with open(config.MOCK_DATA_PATH, encoding="utf-8") as data_file:
            data = json.load(data_file)
        self.users = data["users"]
        self.skus = data["subscribedSkus"]
        self.organization = data["organization"]
        self.inbox_rules_by_upn = data["inboxRules"]
        self.users_without_mailbox = set(data["usersWithoutMailbox"])
        self.roles = data["directoryRoles"]
        self.conditional_access = data["conditionalAccess"]
        self.grants = data["oauth2PermissionGrants"]
        self.service_principals = data["servicePrincipals"]
        self.devices = data["managedDevices"]

    def _last_sign_in(self, user: dict) -> str | None:
        """Turn "signed in N days ago" into the ISO date string Graph would send."""
        days_ago = user["lastSignInDaysAgo"]
        if days_ago is None:
            return None  # never signed in
        moment = self.now - timedelta(days=days_ago)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

    def get_user(self, upn: str) -> dict | None:
        """Find one user by UPN. Mirrors three Graph calls: the user, memberOf, licenseDetails."""
        for user in self.users:
            if user["userPrincipalName"].lower() == upn.lower():
                return {
                    "user": user,  # the full record, phone number and all
                    "groups": [{"displayName": name} for name in user["groups"]],
                    "licenses": [{"skuPartNumber": sku} for sku in user["licenses"]],
                }
        return None

    def subscribed_skus(self) -> list[dict]:
        """Every license the tenant owns. Mirrors GET /subscribedSkus."""
        return self.skus

    def users_without_mfa(self) -> list[dict]:
        """Users with no MFA method registered. Mirrors the userRegistrationDetails report."""
        return [
            {
                "id": user["id"],
                "userPrincipalName": user["userPrincipalName"],
                "userDisplayName": user["displayName"],
                "isMfaRegistered": user["isMfaRegistered"],
                "methodsRegistered": user["methodsRegistered"],
            }
            for user in self.users
            if not user["isMfaRegistered"]
        ]

    def verified_domains(self) -> list[dict]:
        """The tenant's verified domains. Mirrors GET /organization?$select=verifiedDomains."""
        return self.organization["verifiedDomains"]

    def enabled_users(self) -> tuple[list[dict], bool]:
        """Every enabled user, up to MAX_SCAN, like GraphBackend._get_all. Returns (rows, complete)."""
        rows = [
            {"id": user["id"], "userPrincipalName": user["userPrincipalName"], "displayName": user["displayName"]}
            for user in self.users
            if user["accountEnabled"]
        ]
        return rows[: config.MAX_SCAN], len(rows) <= config.MAX_SCAN

    def inbox_rules(self, user_id: str) -> list[dict] | None:
        """One user's inbox rules. None if the user has no mailbox, like Graph's 404."""
        for user in self.users:
            if user["id"] == user_id:
                upn = user["userPrincipalName"]
                if upn in self.users_without_mailbox:
                    return None
                return self.inbox_rules_by_upn.get(upn, [])
        return None

    def disabled_users(self) -> tuple[list[dict], bool]:
        """Every disabled account with its licenses, up to MAX_SCAN.

        Mirrors GET /users?$filter=accountEnabled eq false&$select=...,assignedLicenses.
        Graph lists licenses by skuId, so the part numbers in the JSON are turned
        into IDs here. disabledPlans is what Graph sends too; the tool must drop it.
        """
        sku_ids = {sku["skuPartNumber"]: sku["skuId"] for sku in self.skus}
        rows = [
            {
                "displayName": user["displayName"],
                "userPrincipalName": user["userPrincipalName"],
                "assignedLicenses": [{"skuId": sku_ids[name], "disabledPlans": []} for name in user["licenses"]],
            }
            for user in self.users
            if not user["accountEnabled"]
        ]
        return rows[: config.MAX_SCAN], len(rows) <= config.MAX_SCAN

    def directory_roles(self) -> tuple[list[dict], bool]:
        """Every role in use. Mirrors GET /directoryRoles. Returns (rows, complete)."""
        rows = [{key: value for key, value in role.items() if key != "members"} for role in self.roles]
        return rows, True

    def role_members(self, role_id: str) -> tuple[list[dict], bool]:
        """Everyone holding one role. Mirrors GET /directoryRoles/{id}/members."""
        for role in self.roles:
            if role["id"] == role_id:
                return role["members"], True
        return [], True

    def admin_registration_details(self) -> tuple[list[dict], bool]:
        """MFA registration for users holding any role. Mirrors userRegistrationDetails?$filter=isAdmin eq true."""
        admin_ids = {
            member["id"]
            for role in self.roles
            for member in role["members"]
            if member["@odata.type"] == "#microsoft.graph.user"
        }
        rows = [
            {
                "id": user["id"],
                "userPrincipalName": user["userPrincipalName"],
                "userDisplayName": user["displayName"],
                "isAdmin": True,
                "isMfaRegistered": user["isMfaRegistered"],
                "methodsRegistered": user["methodsRegistered"],
            }
            for user in self.users
            if user["id"] in admin_ids
        ]
        return rows, True

    def managed_devices(self) -> tuple[list[dict], bool]:
        """Every Intune device. Mirrors GET /deviceManagement/managedDevices.

        lastSyncDaysAgo becomes a real date, like lastSignInDaysAgo, so the data
        never goes stale. serialNumber and imei pass through: the tool must drop them.
        """
        rows = []
        for device in self.devices:
            row = {key: value for key, value in device.items() if key != "lastSyncDaysAgo"}
            moment = self.now - timedelta(days=device["lastSyncDaysAgo"])
            row["lastSyncDateTime"] = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
            rows.append(row)
        return rows[: config.MAX_SCAN], len(rows) <= config.MAX_SCAN

    def permission_grants(self) -> tuple[list[dict], bool]:
        """Every delegated permission grant. Mirrors GET /oauth2PermissionGrants."""
        return self.grants, True

    def service_principal(self, object_id: str) -> dict | None:
        """One app. Mirrors GET /servicePrincipals/{id}; None like Graph's 404."""
        return self.service_principals.get(object_id)

    def conditional_access_policies(self) -> tuple[list[dict], bool]:
        """Every Conditional Access policy. Mirrors GET /identity/conditionalAccess/policies."""
        return self.conditional_access["policies"], True

    def security_defaults(self) -> dict:
        """Mirrors GET /policies/identitySecurityDefaultsEnforcementPolicy."""
        return self.conditional_access["securityDefaults"]

    def registration_details(self) -> tuple[list[dict], bool]:
        """The whole MFA registration report. Mirrors userRegistrationDetails with no filter."""
        rows = [
            {
                "id": user["id"],
                "userPrincipalName": user["userPrincipalName"],
                "userDisplayName": user["displayName"],
                "isMfaRegistered": user["isMfaRegistered"],
                "methodsRegistered": user["methodsRegistered"],
            }
            for user in self.users
        ]
        return rows[: config.MAX_SCAN], len(rows) <= config.MAX_SCAN

    def inactive_users(self, cutoff: datetime) -> list[dict]:
        """Users whose last sign-in was on or before `cutoff`.

        Like Graph's filter, this skips users who have never signed in at all,
        because they have no sign-in date to compare.
        """
        cutoff_text = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
        matches = []
        for user in self.users:
            last_sign_in = self._last_sign_in(user)
            if last_sign_in is not None and last_sign_in <= cutoff_text:
                matches.append(
                    {
                        "id": user["id"],
                        "displayName": user["displayName"],
                        "userPrincipalName": user["userPrincipalName"],
                        "signInActivity": {"lastSignInDateTime": last_sign_in},
                    }
                )
        return matches
