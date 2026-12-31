# API Keys (`api-key`)

Plugin ID: `api-key` · Layer: `auth.plugins.ApiKeyPlugin` · TypeScript namespace: `auth.apiKey`

## Key Format & Storage

- Keys follow `<prefix>ak_<id>_<secret>` where `<prefix>` comes from `auth.Config.api_key_prefix` (default `"zrl_"`).
- The full key is returned **once** on creation; only the SHA-256 hex digest of `<secret>` is stored in the database.

## Live Authentication & Least-Privilege Intersection

- Provide `auth.plugins.LiveApiKeyHook` (instead of `auth.NoApiKeyHook`) to authenticate requests carrying `X-Api-Key` or `Authorization: ApiKey <key>`.
- **Least-Privilege Intersection**: When used with `organization` and `role`, an API key's effective permissions are strictly `key.scopes ∩ member_permissions`. Demoting or removing the key's owner immediately reduces or revokes key access.
- **Disabled-Owner Cutoff**: Banning the owning user (`admin` plugin) immediately invalidates all of their API keys.
- **Per-Key Rate Limiting**: Enforced via in-process token buckets (`pkg/ratelimit`) in `LiveApiKeyHook` (or swap in a custom `auth.ApiKeyHook` for cluster-wide limits).
