# Passkey / WebAuthn (`passkey`)

Plugin ID: `passkey` · Layer: `auth.plugins.PasskeyPlugin` · TypeScript namespace: `auth.passkey`

## Configuration

Set `rp_id` and `rp_origin` in `auth.Config` to match your deployed domain (e.g., `rp_id: "app.example.com"`, `rp_origin: "https://app.example.com"`). For local development, use `rp_id: "localhost"` and `rp_origin: "http://localhost:3000"`.

## Supported Algorithms & Security Checks

- **COSE Algorithms**: `ES256` (P-256), `EdDSA` (Ed25519), and `RS256`.
- **Origin & RP ID**: Verifies `rpIdHash` and `clientDataJSON.origin` on every registration and authentication ceremony.
- **Clone Detection**: Enforces strictly monotonic `sign_count` (when non-zero) to detect cloned authenticators.
- **Step-Up Elevation**: Assertions with `uv=true` (User Verification) automatically satisfy `auth.require_step_up_db`.
- **Last-Credential Lockout Defense**: Deleting a passkey (`passkey.delete`) is refused if it is the user's sole remaining authentication method.
