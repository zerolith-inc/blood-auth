# Email & Password Authentication

Plugin ID: `email-password` · Layer: `auth.plugins.EmailPasswordPlugin` · TypeScript namespace: `auth.emailPassword`

## Enable

Include `auth.plugins.EmailPasswordPlugin` in your `bundle` and provide `auth.PasswordHasher` (`auth.Argon2idHasher` or `auth.Pbkdf2Hasher`) and `auth.Mailer`.

## Capabilities

- **Sign-Up (`POST /api/auth/email-password/sign-up`)**: Normalizes email, hashes password with PHC Argon2id/PBKDF2, invokes `before_user_create` / `after_user_create`, creates a session, and dispatches a verification email when `require_email_verification: true`.
- **Sign-In (`POST /api/auth/email-password/sign-in`)**: Verifies PHC hash, transparently upgrades hashes returning `NeedsRehash`, and automatically hands off to a `two-factor` challenge (`{ two_factor_required: true, challenge_token }`) if the user has 2FA enabled.
- **Email Verification**: `send-verification` dispatches a structured `MailMessage` with callback URL; `verify-email` (`POST` or `GET` callback) atomically consumes the single-use hashed token.
- **Password Reset & Change**: `forgot-password` / `reset-password` and authenticated `change-password` revoke existing sessions on password change.

## TypeScript Usage

With `email-password` alone (`--preset core_ep`):

```ts
await auth.emailPassword.signUp({
  email: "ada@example.com",
  password: "correct-horse-battery-staple",
  name: "Ada",
});

const { user, session, token } = await auth.emailPassword.signIn({
  email: "ada@example.com",
  password: "correct-horse-battery-staple",
});
```

When `two-factor` is also enabled (`--plugins email-password,two-factor`), `signIn` returns a discriminated union on `two_factor_required`:

```ts
const res = await auth.emailPassword.signIn({
  email: "ada@example.com",
  password: "correct-horse-battery-staple",
});

if (res.two_factor_required) {
  await auth.twoFactor.verifyTotp({
    challenge_token: res.challenge_token,
    code: "123456",
  });
}
```
