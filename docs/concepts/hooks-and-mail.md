# Mailer, Hooks & Rate Limiting

`blood-auth` wires transactional email, lifecycle hooks, and rate limiting through Blood `service` / `layer` composition so missing providers are caught at compile time.

## 1. Typed Mailer (`auth.Mailer`)

All email-sending plugins (`email-password`, `magic-link`, `email-otp`, `account`, `organization`) dispatch structured `auth.MailMessage` records carrying pre-assembled callback URLs and typed `auth.MailPayload` variants:

```blood
pub layer MyMailer: auth.Mailer needs { http.Client } {
    fn send(msg: auth.MailMessage) fails { auth.Error } {
        // msg.to, msg.kind(), msg.url(), and pattern matching on msg.payload
        ...
    }
}
```

For local development and tests, use `auth.FileMailer(outbox_path)` (appends JSONL records) or a stderr logger like `LogMailer` in [examples/quickstart/main.blood](../../examples/quickstart/main.blood).

## 2. Lifecycle Hooks (`auth.AuthHooks`)

Intercept user and session lifecycle events by providing a custom `layer` for `auth.AuthHooks` (or use `auth.NoAuthHooks` / `auth.ConfiguredAuthHooks`):

- `before_user_create` (can reject sign-ups, e.g. blocked domains)
- `after_user_create`
- `after_session_create`
- `before_user_delete`
- `after_user_delete`

`auth.ConfiguredAuthHooks` enforces `auth.Config.signup_blocked_domains` and optionally logs hook events to `auth.Config.hook_log_path`.

## 3. Rate Limiting (`auth.RateLimitHook` & `auth.ApiKeyHook`)

- **`auth.MemoryRateLimitHook`**: In-process token-bucket rate limiter backed by Blood's `pkg/ratelimit`, configured via `auth.Config.rate_limit_auth_max` and `auth.Config.rate_limit_auth_window_ms`. Use `auth.NoRateLimitHook` to disable.
- **`auth.plugins.LiveApiKeyHook`**: Authenticates organization API keys and enforces per-key token-bucket rate limits in process memory.
- For multi-replica deployments requiring cluster-wide counters, provide custom `auth.RateLimitHook` and `auth.ApiKeyHook` layers backed by shared storage (such as Redis or PostgreSQL).
