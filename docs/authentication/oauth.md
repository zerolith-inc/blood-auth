# OAuth 2.0 / OIDC

Plugin ID: `oauth` · Layer: `auth.plugins.OAuthPlugin` · TypeScript namespace: `auth.oauth`

Requires `http.DnsLookup`, `http.ClientFetch(...)`, and `tls.Tls` (e.g., `tls.Unaudited`) in `provide`.

## Built-In Provider Presets

Pass any combination of presets into `auth.Config.oauth_providers`:

| Provider | Helper | Protocol Details |
|---|---|---|
| Google | `auth.plugins.oauth_google(client_id, client_secret)` | OIDC + PKCE `S256` |
| GitHub | `auth.plugins.oauth_github(client_id, client_secret)` | OAuth 2.0 `/user` + `/user/emails` (`primary && verified`) |
| Microsoft | `auth.plugins.oauth_microsoft(client_id, client_secret, tenant)` | OIDC with `{tenantid}` GUID `tid` issuer verification (`tenant` defaults to `"common"`) |
| Apple | `auth.plugins.oauth_apple(auth.plugins.AppleOAuthOptions { client_id, team_id, key_id, private_key_pem })` | `response_mode=form_post`, PKCS#8 ES256 `client_secret` JWT signing, initial `user` name extraction |
| Discord | `auth.plugins.oauth_discord(client_id, client_secret)` | OAuth 2.0 UserInfo |
| Facebook | `auth.plugins.oauth_facebook(client_id, client_secret)` | OAuth 2.0 UserInfo |
| X (Twitter) | `auth.plugins.oauth_x(client_id, client_secret)` | `client_secret_basic` + PKCE `S256`, supports email-less accounts |

## Security Properties

- **PKCE `S256` & State Cookie Binding**: Every authorization request binds state and PKCE verifier to `__Host-auth.oauth_state` (with `SameSite=None` automatically applied for Apple `form_post`).
- **Open Redirect Defense**: Browser `302` redirects (`return_to` / `error_return_to`) are validated against `auth.Config.trusted_origins` and same-origin relative paths.
- **Secondary Account Linking**: Authenticated users can link additional OAuth providers via `POST /api/auth/oauth/link`, including upgrading `anonymous` guest accounts in place while preserving `user.id`.
