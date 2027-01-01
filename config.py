"""Settings for the server, read once from the .env file.

PowerShell comparison: this is like the param() block at the top of a script.
Everything the rest of the code needs to know about "how am I configured?"
lives here, so there is one place to look.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# The folder this file lives in. Paths below are built from it, so the server
# works no matter which folder Claude Desktop happens to start it from.
PROJECT_DIR = Path(__file__).parent

# Read .env (if it exists) and copy its lines into environment variables.
load_dotenv(PROJECT_DIR / ".env")

# "mock" reads mock_users.json. "graph" calls Microsoft Graph for real.
MODE = os.getenv("MODE", "mock").strip().lower()

# Only used when MODE=graph. They identify your Entra app registration.
# TENANT_ID doubles as the tenant lock: the server refuses any other tenant.
TENANT_ID = os.getenv("TENANT_ID", "").strip()
CLIENT_ID = os.getenv("CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("CLIENT_SECRET", "").strip()

# Guardrail: no tool ever returns more rows than this.
MAX_ROWS = 25

# Some tools must read a whole collection and filter it here (for example,
# every user's inbox rules). This is the most objects any tool reads from one
# collection. If a tenant has more, the tool says its answer may be partial.
MAX_SCAN = 500

# The Global Administrator role's template ID. It is the same in every tenant,
# unlike the role's display name, so we match on this.
GLOBAL_ADMIN_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"

# Tenants that own Microsoft's own apps (Microsoft Services, and Microsoft's
# corporate tenant). App consents owned by these are Microsoft first-party
# apps, not third-party risks, so the app-consents tool skips them.
MICROSOFT_TENANT_IDS = frozenset(
    {
        "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
        "72f988bf-86f1-41af-91ab-2d7cd011db47",
    }
)

# Delegated permissions that give an app access to mail, files, contacts, or
# write access to the directory. A third-party app holding any of these is
# worth a look. Compared case-insensitively.
RISKY_SCOPES = (
    "Mail.Read",
    "Mail.ReadWrite",
    "Mail.Send",
    "MailboxSettings.ReadWrite",
    "Files.Read.All",
    "Files.ReadWrite.All",
    "Sites.Read.All",
    "Sites.ReadWrite.All",
    "Contacts.Read",
    "Directory.ReadWrite.All",
    "User.ReadWrite.All",
    "full_access_as_user",
)

# Guardrail: the only Graph application permissions the app registration may
# hold. All of them only read. If the access token carries any other permission
# (for example User.ReadWrite.All), the server refuses to start. This catches
# someone adding a write permission to the app registration later.
# PowerShell comparison: like checking (Get-MgContext).Scopes before a script runs.
ALLOWED_ROLES = frozenset(
    {
        "User.Read.All",
        "GroupMember.Read.All",
        "AuditLog.Read.All",
        "Organization.Read.All",
        "MailboxSettings.Read",
        "RoleManagement.Read.Directory",
        "DeviceManagementManagedDevices.Read.All",
        "Policy.Read.All",
        "DelegatedPermissionGrant.Read.All",
        "Application.Read.All",
        "Reports.Read.All",
        "ServiceHealth.Read.All",
    }
)

# An Entra role can let an app write even when its Graph permissions only read.
# An access token lists the roles its app holds as template IDs, which are the
# same in every tenant. The server refuses to start with any of these.
# Other IDs are let through: Microsoft puts ordinary ones in every token.
WRITE_ROLES = {
    GLOBAL_ADMIN_TEMPLATE_ID: "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
    "3a2c62db-5318-420d-8d74-23affee5d9d5": "Intune Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
    "729827e3-9c14-49f7-bb1b-9608f156bbb8": "Helpdesk Administrator",
    "c4e39bd9-1100-46d3-8c65-fb160da0071f": "Authentication Administrator",
    "fdd7a751-b60b-444a-984c-02652fe8fa1c": "Groups Administrator",
    "966707d0-3269-4727-9be2-8c3a10f19b9d": "Password Administrator",
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": "Hybrid Identity Administrator",
    "9360feb5-f418-4baa-8175-e2a00bac4301": "Directory Writers",
    "8329153b-31d0-4727-b945-745eb3bc5f31": "Domain Name Administrator",
    "e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8": "Partner Tier2 Support",
}

# Guardrail: every tool call is appended to this file.
AUDIT_LOG_PATH = PROJECT_DIR / "audit.log"

# The fake tenant used in mock mode.
MOCK_DATA_PATH = PROJECT_DIR / "mock_users.json"
