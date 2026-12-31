import ael
import ael.ref
import ael.impl
import packs.security as security

ael.Requirement("blood_auth_framework") {
    title = "Full-stack Blood authentication framework"
    statement = "Deliver a UI-less authentication and authorization framework on official Blood packages with declarative migrations and a generated TypeScript SDK."
}

ael.Decision("verification_first") {
    title = "Freeze formal and executable oracles first"
    statement = "Prove protocol invariants and pin independent negative-control verifiers before implementing product packages."
    rationale = "Prevent product code from weakening cryptographic, session-cache, RBAC, migration, or SDK type-safety acceptance criteria."
    governs = [ref.component("verification_harness"), ref.component("auth_core"), ref.component("auth_plugins"), ref.component("auth_openssl"), ref.component("auth_cli"), ref.component("ts_client")]
    motivated_by = [ref.requirement("blood_auth_framework")]
}

ael.Decision("public_plugin_boundary") {
    title = "Isolate official plugins behind public API"
    statement = "Place all ten official plugins in a separate package consuming only the public auth_core catalog and service contracts."
    rationale = "Guarantee third-party plugin authors have exact parity with first-party plugins."
    governs = [ref.component("auth_core"), ref.component("auth_plugins")]
    motivated_by = [ref.requirement("blood_auth_framework")]
}

ael.Decision("ffi_isolation") {
    title = "Confine native FFI to auth_openssl"
    statement = "Keep auth_core and auth_plugins free of FFI and Unsafe code and isolate OpenSSL and Argon2id bindings inside auth_openssl."
    rationale = "Preserve portable compilation across native Linux, macOS, and WebAssembly Web Crypto layers."
    governs = [ref.component("auth_core"), ref.component("auth_plugins"), ref.component("auth_openssl")]
    motivated_by = [ref.requirement("blood_auth_framework")]
}

ael.Interface("http_ingress") {
    title = "Untrusted HTTP authentication requests"
    statement = "Carry browser cookie, bearer token, API key, OAuth callback, WebAuthn assertion, and SAML response inputs over pkg/http."
    mechanism = "wire"
}

security.Label(ref.interface("http_ingress")) {
    integrity = "untrusted"
    confidentiality = "public"
}

ael.Interface("plugin_catalog_api") {
    title = "Composable plugin catalog service"
    statement = "Register plugin schemas, migrations, endpoints, session extensions, and SDK manifest descriptors through wrapping Blood layers."
    mechanism = "plugin"
    preserves = [ref.invariant("schema_and_migrations"), ref.invariant("sdk_and_codegen")]
}

ael.Interface("crypto_services") {
    title = "Swappable password and signature services"
    statement = "Abstract PHC password hashing, asymmetric signature verification, and AEAD sealing behind capability-free Blood services."
    mechanism = "api"
    preserves = [ref.invariant("crypto_and_secrets")]
}

ael.Interface("manifest_contract") {
    title = "Canonical JSON SDK manifest"
    statement = "Export enabled plugins, typed endpoint schemas, and session extension shapes from Blood as the single source of truth."
    mechanism = "format"
    preserves = [ref.invariant("sdk_and_codegen")]
}

# ── Invariants V0..V6 ────────────────────────────────────────────────────────────────────────

ael.Invariant("evidence_integrity") {
    title = "V0 Frozen evidence and negative controls"
    statement = "Pin all formal models and verifiers, refute every deliberate bug mutation, and separate specification PRs from product PRs."
    category = "safety"
    scope = [ref.component("verification_harness")]
}

ael.Invariant("crypto_and_secrets") {
    title = "V1 Hashed tokens and AEAD AAD binding"
    statement = "Hash bearer and verification secrets with SHA-256 before storage, bind AEAD ciphertexts to owner AAD, and forbid FFI in core."
    category = "security"
    scope = [ref.component("auth_core"), ref.component("auth_openssl"), ref.component("verification_harness")]
}

ael.Invariant("session_cache_and_csrf") {
    title = "V2 Token-bound cookie cache and CSRF"
    statement = "Bind short-lived encrypted session caches to the session token hash, bypass cache on strict mutations, and enforce Origin CSRF."
    category = "security"
    scope = [ref.component("auth_core"), ref.component("verification_harness")]
}

ael.Invariant("authn_protocols") {
    title = "V3 Phishing-resistant authentication ceremonies"
    statement = "Enforce PKCE S256, verified-email OAuth linking, atomic single-use tokens, TOTP replay watermarks, and WebAuthn clone detection."
    category = "security"
    scope = [ref.component("auth_plugins"), ref.component("verification_harness")]
}

ael.Invariant("multitenant_rbac_and_enterprise") {
    title = "V4 Tenant isolation and SAML XSW defense"
    statement = "Isolate organization and team memberships, intersect API-key scopes with member roles, verify SSO domains, and reject SAML XSW."
    category = "security"
    scope = [ref.component("auth_plugins"), ref.component("verification_harness")]
}

ael.Invariant("schema_and_migrations") {
    title = "V5 Topological per-plugin migrations"
    statement = "Order plugin migrations topologically, reject checksum tampering, and preserve identical semantics on SQLite and PostgreSQL 18."
    category = "consistency"
    scope = [ref.component("auth_core"), ref.component("auth_cli"), ref.component("verification_harness")]
}

ael.Invariant("sdk_and_codegen") {
    title = "V6 Manifest-driven TypeScript type safety"
    statement = "Generate TypeScript client methods and reactive session extensions strictly for enabled plugins and reject disabled calls at compile time."
    category = "safety"
    scope = [ref.component("auth_cli"), ref.component("ts_client"), ref.component("verification_harness")]
}

# ── Components, States, and Operations ───────────────────────────────────────────────────────

ael.Component("verification_harness") {
    title = "Formal proofs and independent oracles"
    statement = "Verify formal models, negative-control mutations, live PostgreSQL 18 and SQLite parity, and HTTP/SDK end-to-end compliance."
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [
        ref.invariant("evidence_integrity"),
        ref.invariant("crypto_and_secrets"),
        ref.invariant("session_cache_and_csrf"),
        ref.invariant("authn_protocols"),
        ref.invariant("multitenant_rbac_and_enterprise"),
        ref.invariant("schema_and_migrations"),
        ref.invariant("sdk_and_codegen")
    ]
}

impl.Bind(ref.component("verification_harness")) {
    owns = [impl.glob("verification/**/*.py")]
}

ael.Component("auth_core") {
    title = "FFI-free authentication core"
    statement = "Manage users, sessions, encrypted cookie caches, CSRF guards, schema IR migrations, and plugin composition without FFI."
    implements = [ref.interface("plugin_catalog_api"), ref.interface("manifest_contract")]
    consumes = [ref.interface("http_ingress"), ref.interface("crypto_services")]
    forbids = [
        ael.Forbid(ref.component("auth_plugins")) { per = [ref.decision("public_plugin_boundary")] },
        ael.Forbid(ref.component("auth_openssl")) { per = [ref.decision("ffi_isolation")] }
    ]
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [ref.invariant("crypto_and_secrets"), ref.invariant("session_cache_and_csrf"), ref.invariant("schema_and_migrations")]
}

security.Label(ref.component("auth_core")) {
    privilege = "privileged"
}

ael.State(ref.component("auth_core"), "auth_storage") {
    title = "Core relational authentication tables"
    statement = "Persist users, hashed session tokens, encrypted provider credentials, single-use verifications, and per-plugin migration checksums."
    form = "store"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    preserves = [ref.invariant("crypto_and_secrets"), ref.invariant("schema_and_migrations")]
}

security.Label(ref.component("auth_core").state("auth_storage")) {
    integrity = "validated"
    confidentiality = "secret"
}

ael.Operation(ref.component("auth_core"), "authenticate_request") {
    title = "Validate credentials, cache AAD, and CSRF"
    statement = "Enforce header precedence, Origin CSRF, and token-bound AEAD cookie cache or database session lookup before granting capabilities."
    interface = ref.interface("http_ingress")
    reads = [ref.component("auth_core").state("auth_storage")]
    writes = [ref.component("auth_core").state("auth_storage")]
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [ref.invariant("crypto_and_secrets"), ref.invariant("session_cache_and_csrf")]
}

security.Label(ref.component("auth_core").operation("authenticate_request")) {
    sanitizes = [ref.invariant("crypto_and_secrets"), ref.invariant("session_cache_and_csrf")]
}

ael.Component("auth_plugins") {
    title = "Fourteen official authentication plugins"
    statement = "Implement email-password, OAuth, magic-link, email-OTP, 2FA, passkey, account, organization, team, role, API-key, SSO, admin, and anonymous plugins via public core APIs."
    uses = [
        ael.Use(ref.component("auth_core")) {
            via = [ref.interface("plugin_catalog_api")]
        }
    ]
    consumes = [ref.interface("http_ingress"), ref.interface("plugin_catalog_api"), ref.interface("crypto_services")]
    forbids = [
        ael.Forbid(ref.component("auth_openssl")) { per = [ref.decision("ffi_isolation")] }
    ]
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [ref.invariant("authn_protocols"), ref.invariant("multitenant_rbac_and_enterprise")]
}

security.Label(ref.component("auth_plugins")) {
    privilege = "privileged"
}

ael.State(ref.component("auth_plugins"), "plugin_storage") {
    title = "Plugin authentication and tenant tables"
    statement = "Store TOTP watermarks, WebAuthn COSE keys, organizations, teams, RBAC roles, hashed API keys, and verified SSO providers."
    form = "store"
    persistence = "disk"
    access = "owner_only"
    concurrency = "mvcc"
    preserves = [ref.invariant("authn_protocols"), ref.invariant("multitenant_rbac_and_enterprise")]
}

security.Label(ref.component("auth_plugins").state("plugin_storage")) {
    integrity = "validated"
    confidentiality = "secret"
}

ael.Operation(ref.component("auth_plugins"), "execute_ceremony") {
    title = "Verify protocol ceremonies and tenant RBAC"
    statement = "Validate cryptographic challenges, PKCE, TOTP watermarks, WebAuthn counters, SAML XSW rules, and organization permissions before mutation."
    interface = ref.interface("http_ingress")
    reads = [ref.component("auth_plugins").state("plugin_storage"), ref.component("auth_core").state("auth_storage")]
    writes = [ref.component("auth_plugins").state("plugin_storage"), ref.component("auth_core").state("auth_storage")]
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [ref.invariant("authn_protocols"), ref.invariant("multitenant_rbac_and_enterprise")]
}

security.Label(ref.component("auth_plugins").operation("execute_ceremony")) {
    sanitizes = [ref.invariant("authn_protocols"), ref.invariant("multitenant_rbac_and_enterprise")]
}

ael.Component("auth_openssl") {
    title = "Native OpenSSL and Argon2id backend"
    statement = "Provide zero-Unsafe C11 bindings for OpenSSL 3 symmetric/asymmetric primitives and RFC 9106 Argon2id on Linux and macOS."
    implements = [ref.interface("crypto_services")]
    forbids = [
        ael.Forbid(ref.component("auth_plugins")) { reason = "Crypto backend must remain independent of HTTP plugin logic." }
    ]
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [ref.invariant("crypto_and_secrets")]
}

ael.Component("auth_cli") {
    title = "Migration, codegen, and probe CLI"
    statement = "Execute per-plugin SQL generation, live database migrations, AuthManifest export, TypeScript SDK codegen, and test server commands."
    uses = [ref.component("auth_core"), ref.component("auth_plugins"), ref.component("auth_openssl")]
    consumes = [ref.interface("manifest_contract")]
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [ref.invariant("schema_and_migrations"), ref.invariant("sdk_and_codegen")]
}

ael.Component("ts_client") {
    title = "Generated TypeScript SDK and stores"
    statement = "Generate plugin-exact TypeScript clients from AuthManifest and synchronize session state with SolidJS and React."
    consumes = [ref.interface("manifest_contract")]
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [ref.invariant("sdk_and_codegen")]
}

ael.Flow("verification_pipeline") {
    title = "Pre-implementation and continuous verification flow"
    statement = "Run AEL strict checks, formal proofs, mutation negative controls, and dual-database HTTP and TypeScript end-to-end suites."
    mode = "pipeline"
    steps = [
        "Validate AEL architecture rules, taint sanitization paths, and pinned verifier file hashes.",
        "Prove capability, migration, bit-vector protocol, relational RBAC, and concurrent session-cache invariants in Lean, Z3, Alloy, and TLC.",
        "Execute independent cryptographic, SQLite/PostgreSQL 18 migration, session race, protocol ceremony, SAML XSW, and TypeScript 7 codegen verifiers.",
        "Replay identical acceptance suites against the compiled Blood server and generated TypeScript SDK across SQLite and PostgreSQL 18."
    ]
    satisfies = [ref.requirement("blood_auth_framework")]
    preserves = [ref.invariant("evidence_integrity")]
}

# ── Verifier Bindings (every tracked verification/formal/tooling file) ───────────────────────

impl.Bind(ref.invariant("evidence_integrity")) {
    verified_by = [
        impl.file(".github/workflows/verify.yml", purpose = "CI verification gate and base evidence check."),
        impl.file("flake.lock", purpose = "Pinned Nixpkgs dependency graph."),
        impl.file("flake.nix", purpose = "Pinned Blood 0.0.29, formal provers, PostgreSQL 18, and TypeScript devShell."),
        impl.file("formal/laws.sh", purpose = "Formal proof and negative-control runner."),
        impl.file("nix/blood.nix", purpose = "SHA-256 verified Blood 0.0.29 compiler derivation."),
        impl.file("tools/evidence", purpose = "Pin inventory, non-weakening, and PR separation gate."),
        impl.file("tools/verify", purpose = "Unified quick, all, and stress verification driver."),
        impl.file("verification/check_obligations.py", purpose = "Obligation and mutation audit aggregator."),
        impl.file("verification/common/contracts.py", purpose = "Immutable release contract generation and preset/schema/SDK contract specs."),
        impl.file("verification/common/db_harness.py", purpose = "Ephemeral PostgreSQL 18 and SQLite test harness."),
        impl.file("verification/common/server_harness.py", purpose = "Live Blood HTTP server harness."),
        impl.file("verification/obligations.json", purpose = "Canonical V0..V6 obligation and mutation ledger.")
    ]
}

impl.Bind(ref.invariant("crypto_and_secrets")) {
    verified_by = [
        impl.file("formal/smt/TokenSecurity.smt2", purpose = "Z3 bit-vector proofs for cookie prefixes, precedence, TOTP, WebAuthn, redirect, and OTP rules."),
        impl.file("verification/crypto/check.py", purpose = "Independent Argon2id, PBKDF2, AES-GCM AAD, Ed25519, ES256 verify/sign, RS256, PS256, and FFI boundary verifier.")
    ]
}

impl.Bind(ref.invariant("session_cache_and_csrf")) {
    verified_by = [
        impl.file("formal/smt/TokenSecurity.smt2", purpose = "Z3 proof of CSRF, header precedence, and SameSite=None form_post cookie security."),
        impl.file("formal/tla/SessionLifecycle.tla", purpose = "TLA+ model of token-bound cookie cache, revocation, and atomic single-use tokens."),
        impl.file("verification/session/check.py", purpose = "Hypothesis property tests, cookie-cache swap, CSRF, revocation, rate-limit, hooks, and 12-way race verifier.")
    ]
}

impl.Bind(ref.invariant("authn_protocols")) {
    verified_by = [
        impl.file("formal/smt/TokenSecurity.smt2", purpose = "Z3 proof of TOTP watermark, WebAuthn clone counter, Open Redirect guard, and Email OTP attempt ceiling."),
        impl.file("verification/protocols/check.py", purpose = "Email-password, OAuth PKCE S256, magic-link, 2FA TOTP, and WebAuthn COSE verifier."),
        impl.file("verification/protocols/v02_ceremonies.py", purpose = "Seven OAuth presets, UserInfo, Apple form_post/ES256, structured Mailer, Email OTP, Account self-service, and Anonymous upgrade verifier.")
    ]
}

impl.Bind(ref.invariant("multitenant_rbac_and_enterprise")) {
    verified_by = [
        impl.file("formal/alloy/MultiTenantRbac.als", purpose = "Alloy relational check of cross-tenant RBAC, team org containment, API key scopes, SSO domain, sole-owner protection, and ban cutoff."),
        impl.file("formal/lean/Capabilities.lean", purpose = "Lean 4 proofs of capability non-interference, StepUp, API-key least privilege, disabled-user cutoff, impersonation limits, and last-credential safety."),
        impl.file("verification/tenancy/check.py", purpose = "Organization, team, role, API-key rate-limit/scope, and SAML 2.0 XSW verifier."),
        impl.file("verification/tenancy/v02_org_admin.py", purpose = "Organization operational lifecycle and Admin ban/impersonation verifier.")
    ]
}

impl.Bind(ref.invariant("schema_and_migrations")) {
    verified_by = [
        impl.file("formal/lean/MigrationOrder.lean", purpose = "Lean 4 proofs of per-plugin migration idempotency, checksum tamper refusal, and prefix preservation."),
        impl.file("verification/schema/check.py", purpose = "Topological schema IR migrator and live SQLite + PostgreSQL 18 parity verifier.")
    ]
}

impl.Bind(ref.invariant("sdk_and_codegen")) {
    verified_by = [
        impl.file("verification/sdk/check.py", purpose = "AuthManifest validation and TypeScript 7 positive/negative plugin codegen verifier.")
    ]
}
