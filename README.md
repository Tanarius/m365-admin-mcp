# M365 Admin MCP Server

[![tests](https://github.com/Tanarius/m365-admin-mcp/actions/workflows/tests.yml/badge.svg)](https://github.com/Tanarius/m365-admin-mcp/actions/workflows/tests.yml)

An MCP server that lets Claude answer Microsoft 365 and Entra ID admin and security questions through Microsoft Graph.

It gives an AI assistant read-only access to admin data, with limits on what it can see and a log of everything it asks.

## Why I built this

At an MSP I check MFA gaps and stale accounts across many tenants. I wanted to see if an AI could do that safely.

## Demo

Claude Desktop connected to the server, running against my test tenant (sped up, about 30 seconds). Two questions: which admins have no MFA, then a full tenant health report. Every finding in the report was planted on purpose, see [Tested against a live tenant](#tested-against-a-live-tenant).

![Claude Desktop asking which admins lack MFA, then running a tenant health report](docs/demo.gif)

<details>
<summary>Earlier screenshot</summary>

<img width="829" height="1261" alt="MCP Screenshot" src="https://github.com/user-attachments/assets/8c6de63f-7c19-4a7c-bcc3-0580aa2daecd" />

</details>

## What it does

Fourteen tools. All of them only read data.

### Admin basics

| Tool | Example question | Graph call | License needed |
| --- | --- | --- | --- |
| `get_user(upn)` | "Tell me about jane@contoso.com" | `GET /users/{upn}`, `/transitiveMemberOf`, `/licenseDetails` | None |
| `user_security_check(upn)` | "Is anyone forwarding Jane's mail? Is it safe to unblock her?" | `GET /users/{id}/mailFolders/inbox/messageRules`, `/organization`, `/reports/authenticationMethods/userRegistrationDetails/{id}` | Entra ID P1 for MFA status |
| `license_summary()` | "How many E3 licenses are left?" | `GET /subscribedSkus` | None |
| `list_users_without_mfa()` | "Who isn't set up for MFA?" | `GET /reports/authenticationMethods/userRegistrationDetails` | Entra ID P1 |
| `find_inactive_users(days=90)` | "Who hasn't signed in for 90 days?" | `GET /users?$filter=signInActivity/lastSignInDateTime le {date}` | Entra ID P1 |

### Helping one person

These answer "why isn't it working for them?". Tested in mock mode and against simulated Graph responses, not a live tenant yet.

| Tool | Example question | Graph call | License needed |
| --- | --- | --- | --- |
| `recent_sign_ins(upn, days=7)` | "Why can't Jane sign in?" | `GET /auditLogs/signIns?$filter=userId eq '{id}'` | Entra ID P1 |
| `mailbox_status(upn)` | "Is Jane's mailbox full?" | `GET /users/{id}/mailboxSettings`, `/reports/getMailboxUsageDetail(period='D7')` | Exchange Online |
| `service_health()` | "Is Outlook down, or is it just us?" | `GET /admin/serviceAnnouncement/healthOverviews?$expand=issues` | None |

### Security review

| Tool | Example question | Graph call | License needed |
| --- | --- | --- | --- |
| `tenant_health_report()` | "Give me a security overview of this tenant." | Runs eight checks, using the other tools in this table plus the MFA and inactive-user checks | Per check |
| `list_external_forwarding_rules()` | "Is anyone forwarding company mail outside the company?" | `GET /users/{id}/mailFolders/inbox/messageRules` for each enabled user | Exchange Online |
| `list_privileged_users()` | "Who are our admins, and do they all have MFA?" | `GET /directoryRoles`, `/directoryRoles/{id}/members`, the MFA registration report | Entra ID P1 for MFA status |
| `find_licensed_disabled_users()` | "Are we paying for licenses on disabled accounts?" | `GET /users?$filter=accountEnabled eq false` | None |
| `conditional_access_summary()` | "Is MFA enforced for everyone? Is legacy sign-in blocked?" | `GET /identity/conditionalAccess/policies`, `/policies/identitySecurityDefaultsEnforcementPolicy` | Entra ID P1 |
| `list_risky_app_consents()` | "Has anyone given a third-party app access to our mail?" | `GET /oauth2PermissionGrants`, `/servicePrincipals/{id}` | None |
| `find_device_risks(days=30)` | "Which devices haven't checked in, or are out of compliance?" | `GET /deviceManagement/managedDevices` | Intune |

Each tool is marked read-only and non-destructive in its MCP annotations, so the client knows it can't change anything.

`tenant_health_report` returns counts and one sentence per check, never names. Each row names the tool to ask next for the details. If a check can't run, for example because the tenant has no Entra ID P1, that check is marked `unavailable` and the rest still run.

## Example conversation

From mock mode. The tool output is shortened here.

> **You:** Give me a security overview of this tenant.

Claude calls `tenant_health_report`, which returns one row per check:

| Check | Status | Finding |
| --- | --- | --- |
| Users without MFA | warning | 3 users have no MFA registered. |
| Admin accounts | warning | 1 admin has no MFA registered. |
| External mail forwarding | warning | 2 mailboxes forward mail outside the company. 1 mailbox has only a disabled external forwarding rule. |
| Risky app consents | warning | 3 third-party apps can access mail, files, contacts or the directory; 2 from unverified publishers. |
| Conditional Access | warning | Legacy authentication is not blocked (the blocking policy is report-only). |
| Device risks (30 days) | warning | 3 devices need attention: 2 not synced in 30 days, 2 noncompliant. |
| Inactive users (90 days) | warning | 3 users have not signed in for 90 days or more. |
| Licenses on disabled accounts | warning | 2 disabled accounts still hold 3 licenses. |

> **You:** Who is forwarding mail outside the company?

The forwarding row names `list_external_forwarding_rules` as its details tool, so Claude calls it:

| User | Rule | Enabled | Action | External recipients |
| --- | --- | --- | --- | --- |
| ben.carter@contoso.com | Send to personal | yes | forwardTo | ben.carter.home@gmail.com |
| grace.kim@contoso.com | Copy to manager and archive | yes | forwardAsAttachmentTo | grace.archive@outlook.com |
| elena.rossi@contoso.com | Old consultant copy | no | redirectTo | elena@Fabrikam.com |

Grace's rule also copies a colleague. Only the outside address is listed. A rule that forwards only inside the company is not listed at all.

## How it works

```mermaid
flowchart LR
    A[Claude] -->|tool call over stdio| B[MCP server]
    B --> C[Guardrails]
    C -->|MODE=graph| D[Microsoft Graph]
    C -->|MODE=mock| E[mock_users.json]
```

1. Claude picks a tool based on its description and sends the call to the server.
2. The server checks the inputs, then asks a backend for the data.
3. In graph mode, the backend signs in as an Entra app registration and checks the token: right tenant, and no permission outside the read-only list.
4. The guardrails trim the fields, cap the rows, and write one line to the audit log.
5. Claude gets a short JSON answer and replies in plain English.

`MODE` in `.env` picks the backend. Mock mode reads a fake tenant, so you can run everything without a Microsoft account. On startup the server writes one line to stderr saying which mode it is in.

## Guardrails

| Guardrail | What it does |
| --- | --- |
| Read-only permissions | The app registration only has read permissions, and the code only sends GET requests. Microsoft refuses a write even if one were attempted. |
| Write-permission guard | The server reads the permissions in its access token before every request. If any permission is not on the read-only list in `config.ALLOWED_ROLES`, it refuses to run. This catches someone adding a write permission to the app registration later. |
| Tenant lock | The server reads the tenant ID from the access token and won't start if it doesn't match `TENANT_ID` in `.env`. |
| Result cap | Each tool returns 25 rows at most and says when the list was cut. |
| Scan limit | Tools that check a whole collection read at most 500 objects from it, and say when the answer may be partial. |
| Field trimming | Tools return a fixed set of fields. No phone numbers, addresses, IP addresses, sign-in locations, rule conditions or directory IDs. Service health includes Microsoft's public issue numbers. |
| Honest gaps | Microsoft's MFA report can lag behind the directory. When it is missing users, the MFA tools say the answer is incomplete instead of reporting zero, and list those users as unknown. |
| Audit log | Each tool call adds a line to `audit.log`: time, mode (mock or graph), tool, inputs, row count, success or error. A result built on incomplete data, such as an MFA report that hasn't filled in, is marked `reportIncomplete`. It logs counts, not user data. The health report is one line. |
| Secrets out of code | The client secret is kept in `.env`, which is in `.gitignore`. |

## Threat model

The guardrails above are the controls. This is what they protect, and from whom.

**What needs protecting:** tenant data the server reads through Graph (users, admins, MFA status, mail rules, app consents), and the client secret in `.env`.

| Risk | How it's limited |
| --- | --- |
| A prompt-injected AI client asks for something harmful, for example to change a user or delete a rule | There is no tool that writes. The Graph code only sends GET requests, and the app has read-only permissions, so Microsoft would refuse a write anyway. |
| The app registration later gets a write permission by mistake | The permission check reads the token before every request and stops on any permission not in `config.ALLOWED_ROLES`. |
| The server points at the wrong tenant, such as a client's tenant instead of the lab | The tenant lock compares the token's tenant with `TENANT_ID` and refuses to run on a mismatch. |
| A question pulls more data into the AI chat than it needs | Results are capped at 25 rows, scans at 500 objects, and each tool returns a fixed set of fields with no phone numbers, addresses or directory IDs. |
| Nobody can tell afterwards what was asked | Every call is a line in `audit.log`, with counts instead of user data. |

**What it does not protect against:**

- A stolen client secret. Someone with it can call Graph directly and skip every check here. Only the read-only permissions limit them. Delete the secret in Entra right away if it leaks. A certificate instead of a secret is on the roadmap.
- What the AI client does with the answers. Results land in the chat, and the client's own history and storage are outside this server's control.

## Permissions

All twelve are Microsoft Graph application permissions. All are read-only. This table is also the server's allowed list: any other permission stops it from starting.

| Permission | Used by | Why |
| --- | --- | --- |
| `User.Read.All` | `get_user`, `find_inactive_users`, forwarding, licensed disabled users, MFA report check | Read user profiles and licenses |
| `GroupMember.Read.All` | `get_user` | Read the groups a user belongs to, directly or through another group |
| `AuditLog.Read.All` | `list_users_without_mfa`, `find_inactive_users`, `list_privileged_users`, `recent_sign_ins`, `user_security_check` | Read MFA registration and sign-in activity |
| `Organization.Read.All` | `license_summary`, forwarding, licensed disabled users, `user_security_check` | Read license SKUs and verified domains |
| `MailboxSettings.Read` | `list_external_forwarding_rules`, `mailbox_status`, `user_security_check` | Read inbox rules, and whether a mailbox exists |
| `RoleManagement.Read.Directory` | `list_privileged_users`, `get_user` | Read admin roles and their members |
| `Policy.Read.All` | `conditional_access_summary` | Read Conditional Access and security defaults |
| `DelegatedPermissionGrant.Read.All` | `list_risky_app_consents` | Read which apps users and admins consented to |
| `Application.Read.All` | `list_risky_app_consents` | Read each app's name, owner and publisher |
| `DeviceManagementManagedDevices.Read.All` | `find_device_risks` | Read Intune devices |
| `Reports.Read.All` | `mailbox_status` | Read mailbox sizes. It also covers every other Microsoft 365 usage report, so leave it out if you don't need this tool |
| `ServiceHealth.Read.All` | `service_health` | Read Microsoft 365 service status |

## Licensing

- **Entra ID P1** is needed for MFA registration data, sign-in activity, and Conditional Access. Without it, those tools and checks say so in plain English.
- **Exchange Online** mailboxes are needed for the forwarding check. Users without a mailbox are skipped.
- **Microsoft Intune** is needed for device data. Without it, or before Intune finishes setting up in a new tenant, the device tool and check say so.
- A Microsoft 365 Business Premium trial includes all three.

## Quickstart in mock mode

No Microsoft account needed. You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Tanarius/m365-admin-mcp.git
cd m365-admin-mcp
uv sync
```

Copy `.env.example` to `.env`. It is already set to `MODE=mock`.

Try the tools in the MCP Inspector:

```bash
uv run mcp dev server.py
```

To use it from Claude Desktop, add this to `claude_desktop_config.json` (Settings, Developer, Edit Config). Change the path to where you cloned the repo, then fully quit and reopen Claude Desktop.

```json
{
  "mcpServers": {
    "m365-admin": {
      "command": "uv",
      "args": ["--directory", "C:\\path\\to\\m365-admin-mcp", "run", "server.py"],
      "env": { "MODE": "mock" }
    }
  }
}
```

If Claude Desktop can't find `uv`, use the full path to `uv.exe` as the `command`.

The `MODE` in this config wins over `.env`. To use a real tenant from Claude Desktop, change it to `"graph"` here too.

For Claude Code:

```bash
claude mcp add m365-admin -e MODE=mock -- uv --directory /path/to/m365-admin-mcp run server.py
```

Then ask Claude "Give me a security overview of this tenant."

## Connecting to a real test tenant

Use a test tenant you own, never a production or client tenant. Several tools need Entra ID P1. A Microsoft 365 Business Premium trial includes it.

1. In the [Entra admin center](https://entra.microsoft.com), go to App registrations and create a new registration. Single tenant, no redirect URI.
2. Under API permissions, add the twelve Microsoft Graph application permissions listed above. Use application permissions, not delegated. Remove the default delegated `User.Read`.
3. Grant admin consent. This needs a Global Administrator.
4. Under Certificates and secrets, create a client secret. Copy the value now. It is only shown once.
5. Fill in `.env` (the file named exactly `.env`, not `.env.example`):

   ```
   MODE=graph
   TENANT_ID=<Directory (tenant) ID>
   CLIENT_ID=<Application (client) ID>
   CLIENT_SECRET=<secret value>
   ```

   `TENANT_ID` must be the GUID, not the domain name. Both IDs are on the app's Overview page.

6. Check that it starts: `uv run python server.py`. It prints one line saying it signed in and passed the tenant lock and permission check, then waits for a client. Press Ctrl+C to stop it. A bad `.env`, a tenant mismatch, or a write permission prints the reason and exits.

## Running tests

```bash
uv run pytest
```

There are 149 tests. They cover every tool in mock mode, the row cap, scan limit, field trimming, the audit log, the tool annotations, and the Graph backend against simulated Graph responses: tenant lock, the write-permission guard, 403, the P1 license error, 429 retry, paging, 404, a tenant where Intune isn't set up yet, and an MFA report that hasn't filled in yet. They need no Microsoft account. GitHub Actions runs them on every push.

## Tested against a live tenant

I set up a Microsoft 365 Business Premium trial tenant as a test lab. I planted problems for the tools to find, plus controls they must not flag, then ran every tool against it from Claude Desktop.

| Tool | What was planted | Result |
| --- | --- | --- |
| `list_external_forwarding_rules` | One user forwarding all mail to a personal address. Control: another user forwarding to an internal address. | Flagged the external rule only |
| `list_privileged_users` | Three Global Admins and an Exchange Admin. Carol, one of the Global Admins, was set up with no MFA. | All four admins listed, `globalAdminCount: 3`. Once Microsoft's MFA report filled in, the three test admins showed `isMfaRegistered: false` and my own admin account showed `true`. |
| `list_users_without_mfa` | Carol, a Global Admin who never registered MFA. Control: my own admin account, which has MFA. | `reportIncomplete: false`, no unknown users. Five accounts listed with no MFA method, Carol included. My account was not listed. The other four are test accounts that never registered a method, including the breakglass account. |
| `find_licensed_disabled_users` | One account blocked from sign-in that still holds a license | Found it, 1 license |
| `conditional_access_summary` | An MFA policy that's on, and a legacy-auth block left in report-only | MFA required for everyone; legacy auth reported as not blocked because the policy is report-only |
| `list_risky_app_consents` | A test app with org-wide `Mail.ReadWrite` from an unverified publisher. Control: a Microsoft app's grant. | Flagged the test app only |
| `license_summary`, `get_user` | | Matched the tenant |
| `tenant_health_report` | All of the above | Every check that could run matched what was planted. The MFA and device checks said why they couldn't tell yet. The whole report was one audit log line. |

The breakglass account shows up without MFA because it has no method registered in this lab. In a real tenant it should have a phishing-resistant method, such as a FIDO2 key kept offline, and stay excluded from Conditional Access.

Not verified live yet:

- **`find_device_risks`.** Intune hadn't finished setting up in the trial tenant. It's tested in mock mode and against simulated Graph responses only.
- **`recent_sign_ins`, `mailbox_status` and `service_health`.** Added after the test tenant was cancelled.
- **`find_inactive_users`.** Nobody in a new tenant has been inactive for 90 days.

What live testing changed:

- **The MFA tool returned `count: 0` when Microsoft's report was empty.** That looks like "everyone has MFA" when the real answer is "unknown", which is the worst way for a security check to fail. It now compares the report with the directory. Users the report is missing come back in `unknownUsers` with `isMfaRegistered: null`, next to `reportIncomplete: true` and a note. They are never counted as having MFA. When I reran both MFA tools on December 27, 2026, the report had filled in: `reportIncomplete` was false, nobody was unknown, and Carol came back without MFA, as planted.
- **The device tool said the tenant wasn't licensed for Intune when it was.** It now reports that Intune isn't set up yet.
- **The audit log didn't show whether a call ran against the mock or the real tenant.** Every line now records the mode, and incomplete results are marked.

## Known limitations

- `list_external_forwarding_rules` sees inbox rules only. Mailbox-level forwarding (`Set-Mailbox -ForwardingSmtpAddress`) is not visible through Microsoft Graph and needs Exchange Online PowerShell. It also checks mailboxes one at a time, which is slow in a large tenant.
- `list_privileged_users` shows active role assignments only. Roles someone is only eligible for through Privileged Identity Management are not shown. When a group holds a role, the group is listed, not its members.
- `list_risky_app_consents` checks delegated permissions only. Application permissions granted to apps are not checked yet.
- Microsoft's MFA registration report can take a day or more to fill in for a new tenant. The MFA tools say so when it is incomplete.
- `recent_sign_ins` shows interactive sign-ins only.
- `mailbox_status` uses a report that is usually a day or two old. If the tenant hides names in usage reports, it can't match anyone and says the size is unknown.
- `service_health` only knows what Microsoft has posted, which can lag behind a new outage.
- `find_inactive_users` doesn't list users who have never signed in. Graph has no sign-in date for them to filter on.
- A stolen client secret bypasses this server's guardrails. Someone with the secret can call Graph directly, so the tenant lock, row cap, trimming, and audit log don't apply. Only the read-only permissions in Entra limit what they can do. If a secret leaks, delete it in Entra right away.
- Graph throttling (429) is retried once, after the wait Graph asks for (30 seconds at most). A second 429 returns an error.

## Roadmap

Details in [NEXT.md](NEXT.md).

- Count accounts that have never signed in as part of the health report
- Mailbox-level forwarding through Exchange Online
- Roles assigned through Privileged Identity Management
- Application permissions granted to apps
- Use a certificate instead of a client secret
- A password reset tool with a human approval step, in its own app registration

## Project layout

| Path | What it is |
| --- | --- |
| `server.py` | The MCP server, the fifteen tools, and the health report checks |
| `guardrails.py` | Field trimming, row cap, scan notes, audit log |
| `mock_backend.py` | Fake tenant, read from `mock_users.json` |
| `graph_backend.py` | Real tenant, through Microsoft Graph |
| `errors.py` | The plain-English Graph error type |
| `config.py` | Settings from `.env`, the allowed permissions, and the risky-scope list |
| `tests/` | pytest tests |

Built on the official [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk), version 2.

## License

MIT. See [LICENSE](LICENSE).

---

Built with Claude Code. I designed the guardrails, tested every tool in mock mode, and ran them against a live Microsoft 365 test tenant with planted findings. See [Tested against a live tenant](#tested-against-a-live-tenant) for what was and wasn't verified.
