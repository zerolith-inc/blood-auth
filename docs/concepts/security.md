# Security Model

## 1. Zero-FFI Core & Plugins

`pkg/auth` (`auth`) and `pkg/plugins` (`auth.plugins`) are mechanically verified to contain **zero FFI** (`ffi`, `allow_ffi`, `extern service`) and **zero `std.Unsafe`**. All native cryptographic bindings (`libcrypto` OpenSSL 3.2+) are isolated in `pkg/openssl` (`auth.openssl`, `caps: []`).

## 2. Password Hashing & Transparent Rehash

- **`auth.Argon2idHasher`** (default with `auth.openssl`): RFC 9106 Argon2id (`m=65536 KiB`, `t=3`, `p=4`) via OpenSSL `EVP_KDF`.
- **`auth.Pbkdf2Hasher`**: Portable PBKDF2-HMAC-SHA-256 (`600,000` iterations) for WebAssembly or non-OpenSSL environments.
- Both verify PHC-encoded strings and return `PasswordVerify.NeedsRehash` when stored parameters fall below the current cost floor; `email-password` transparently upgrades hashes on successful sign-in.

## 3. Secrets & AEAD AAD Binding

- Session tokens, API key secrets, and single-use verification tokens store only **SHA-256** or **master-secret HMAC-SHA-256** digests in the database.
- Sensitive stored secrets (such as TOTP secrets and OAuth provider tokens) are encrypted with AES-256-GCM (`enc:v1:<epoch>:<b64url>`) bound to owner/context AAD, preventing cross-user ciphertext transplantation.
- `auth.Config.master_secret_hex` must be 64 non-zero hex characters (32 bytes). Missing or all-zero secrets fail closed on startup and every request.

## 4. Unforgeable Capability Proofs

Constructors for `auth.VerifiedActor`, `auth.SignedInProof`, and `auth.StepUpProof` are `priv` to `namespace auth`. Downstream handlers declaring `needs { auth.SignedIn }` or `needs { auth.StepUp }` can only be called after `auth.require_signed_in_db` or `auth.require_step_up_db` has verified a live session against the database.

- Impersonated sessions (`admin` plugin) are strictly barred from `StepUp` elevation and admin escalation.
- Passkey deletion and OAuth account unlinking share a last-credential lockout guard so users cannot lock themselves out.
