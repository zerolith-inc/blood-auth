# Two-Factor Authentication (`two-factor`)

Plugin ID: `two-factor` · Layer: `auth.plugins.TwoFactorPlugin` · TypeScript namespace: `auth.twoFactor`

## Flow

1. **Setup (`setup`)**: Generates a TOTP secret (encrypted at rest via AES-256-GCM bound to the user's AAD), an `otpauth://` URI for authenticator apps, and 10 single-use hashed recovery codes. Setup remains staged until verified.
2. **Enable (`enable`)**: Verifies a live 6-digit TOTP code to activate 2FA on the account.
3. **Challenge Handoff**: Once enabled, sign-ins from `email-password`, `magic-link`, and `email-otp` return `{ two_factor_required: true, challenge_token }`. Complete sign-in via `verifyTotp` or `verifyRecovery`.
4. **Step-Up Elevation**: Successful TOTP verification stamps the session for `auth.require_step_up_db` (within `auth.Config.step_up_max_age_ms`, default 15 minutes).

## Security Properties

- **RFC 6238 Replay Watermark**: Tracks the last accepted TOTP time step so a valid code cannot be replayed within the same window.
- **Attempt Caps**: Enforces per-challenge and per-user verification attempt limits.
- **Disable (`disable`)**: Requires fresh verification before turning off 2FA.
