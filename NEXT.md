# Next

Ideas left out on purpose. Everything here stays read-only unless it says otherwise.

## Tools

- **Mailbox-level forwarding.** Graph can't see forwarding set with `Set-Mailbox -ForwardingSmtpAddress`. Reading it needs Exchange Online PowerShell or the Exchange admin API, with its own read-only role.
- **Roles from Privileged Identity Management.** Show roles someone is eligible for, not just active ones. Needs Entra ID P2 and `RoleEligibilitySchedule.Read.Directory`.
- **Application permissions granted to apps.** `list_risky_app_consents` covers delegated grants. App-only grants live in `appRoleAssignments` and can be riskier, since they don't act as a signed-in user.
- **Group members in admin roles.** When a group holds a role, list the people in it.
- **Password reset, with human approval.** The first write tool. It needs its own app registration with one narrow write permission, an approval step before anything runs, and an audit line recording who approved.
- **Option to include users who have never signed in** in `find_inactive_users`.
- **Count never-signed-in accounts in the health report.** The inactive-users check only counts accounts with an old sign-in date. On the test tenant it said "ok" while a Global Admin had never signed in at all. Add those accounts to the check, so an unused admin account shows up as a warning.
- **Option to skip disabled accounts** in the MFA and inactive lists.
- **Friendly license names** (show "Microsoft 365 E3" beside `SPE_E3`).

## Safety

- **Certificate instead of a client secret.** A certificate's private key is harder to leak than a password in a file.
- **Audit log rotation.** `audit.log` grows forever today.

## Scale

- **Multi-tenant support.** One server, several tenants, each with its own app registration and tenant lock. An MSP would want this, with the tenant named in every tool call and audit line.
- **Faster mailbox scans.** The forwarding check reads one mailbox at a time. A few requests in parallel would help in large tenants. Graph's `$batch` endpoint is faster still, but it is a POST, which the GET-only rule forbids.
- **Smaller pages.** Ask Graph for 26 rows with `$top` where the endpoint supports it, instead of a full page.
