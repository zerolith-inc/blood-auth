# Account Self-Service (`account`)

Plugin ID: `account` · Layer: `auth.plugins.AccountPlugin` · TypeScript namespace: `auth.account`

Provides standard user self-service endpoints without requiring custom boilerplate:

- **Active Device Sessions**: List active sessions (`listSessions`) with `ip_address`, `user_agent`, and `current` flag; revoke a single device session or revoke all other sessions (`revokeOtherSessions`).
- **Profile Updates**: Update display name and avatar image, automatically refreshing the encrypted session cookie cache.
- **Verified Email Change**: Dispatches a verification link to the new address via `auth.Mailer` and updates the email only after atomic token consumption.
- **Linked Accounts**: List linked OAuth accounts and unlink secondary providers (protected by the shared last-credential lockout guard).
- **Account Deletion**: Deletes the user and revokes all sessions (blocked if the user is the sole owner of an active organization).
