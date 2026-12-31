# Passwordless & Anonymous Authentication

`blood-auth` includes three first-party plugins for passwordless and zero-friction guest sign-in.

## Magic Link (`magic-link`)

Layer: `auth.plugins.MagicLinkPlugin` · TypeScript namespace: `auth.magicLink`

- Enumeration-safe email request endpoint dispatches a `MailPayload.MagicLink` callback URL via `auth.Mailer`.
- Single-use verification token is stored hashed and consumed atomically (`POST` or `GET /api/auth/magic-link/verify`).
- Hands off to `two-factor` challenge when 2FA is enabled for the user.

## Email OTP (`email-otp`)

Layer: `auth.plugins.EmailOtpPlugin` · TypeScript namespace: `auth.emailOtp`

- Issues a 6-digit OTP hashed with master-secret `HMAC-SHA256`.
- Enforces a permanent **5-attempt invalidation ceiling** per challenge.
- Supports `two-factor` handoff on verified sign-in.

## Anonymous Guest Sessions (`anonymous`)

Layer: `auth.plugins.AnonymousPlugin` · TypeScript namespace: `auth.anonymous`

- Creates a real session backed by a synthetic internal email (`*@anon.blood-auth.internal`) so guest users can use your app immediately.
- Upgrade in place via `link-email` (or `oauth/link`) **without changing `user.id`**, preserving all application data created during the guest session.
