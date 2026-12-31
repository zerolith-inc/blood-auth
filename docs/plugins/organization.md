# Organizations, Teams & RBAC (`organization`, `team`, `role`)

Multi-tenant B2B authorization is composed from three plugins plus `auth.plugins.OrgLive`:

- **`organization`** (`OrganizationPlugin`): Organizations (`create`, `list`, `get`, `update`, `delete`), memberships, invitations (`invite`, `invitations`, `resend-invite`, `cancel-invite`, `accept-invite`), and `session.plugins.organization.active_org_id`.
- **`team`** (`TeamPlugin`, requires `OrganizationPlugin`): Sub-organization teams enforcing same-organization membership invariants and `session.plugins.team.active_team_id`.
- **`role`** (`RolePlugin`, requires `OrganizationPlugin`): Built-in (`owner`, `admin`, `member`) and per-organization custom RBAC roles with privilege-escalation guards.

## Built-In Safety Invariants

- **Sole-Owner Protection**: `remove-member`, `leave`, and `account` deletion refuse to orphan an organization by removing its last remaining `owner`.
- **Cross-Tenant Isolation**: Team membership, role assignment, and RBAC checks strictly scope queries to the target `org_id`.
- **Route Enforcement**: Use `auth.authenticate_verified_actor(snap, req, false)?` followed by `auth.plugins.require_actor_org_permission(verified.actor(), org_id, "billing:write")?` inside your `AppRoutes` layer.
