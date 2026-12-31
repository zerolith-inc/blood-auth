# Admin (`admin`)

Plugin ID: `admin` · Layer: `auth.plugins.AdminPlugin` · TypeScript namespace: `auth.admin`

## Bootstrapping System Admins

Configure initial administrators in `auth.Config`:

- `admin_emails`: List of email addresses granted system admin access.
- `admin_user_ids`: List of user IDs granted system admin access.

## Capabilities

- **User Listing & Role Assignment**: Search and list users, promote/demote system admins.
- **Immediate Ban Cutoff (`ban-user` / `unban-user`)**: Banning a user immediately invalidates active DB sessions, blocks cookie-cache mutations, revokes API key access, and rejects new logins.
- **Audited Impersonation (`impersonate` / `stop-impersonating`)**: Issues a session carrying `session.plugins.admin.impersonated_by`. Impersonated sessions are **strictly barred** from `StepUp` elevation and admin privilege escalation.
