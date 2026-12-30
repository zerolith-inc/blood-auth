# blood-auth

UI-less, full-stack authentication and authorization framework built on the official Blood stack (`pkg/http`, `pkg/sql`, `pkg/crypto`) with declarative database migrations and a manifest-generated TypeScript SDK.

## Engineering & Verification Principles

- **Product & Boundaries**: The backend framework and CLI are implemented in Blood (`0.0.26`), and the frontend client runtime is implemented in TypeScript 7 (`pnpm`, `oxlint`, `oxfmt`, `fallow`, Vitest).
- **Strict FFI Isolation**: `pkg/auth` (`auth` core) and `pkg/plugins` (`auth.plugins` — all 10 official plugins) maintain zero FFI (`ffi`, `allow_ffi`, `extern service`, and `std.Unsafe` are forbidden). Official plugins use only the public `pkg/auth` API available to third-party plugin authors. Native cryptographic bindings are isolated in `pkg/openssl` (`auth.openssl`, `caps: []`, zero `std.Unsafe`).
- **Verification-First Workflow**:
  - Changes to specifications, invariants, or verifiers must be defined first in [.ael/system.k](.ael/system.k) and independent verifiers (`formal/` and `verification/`), validated against both positive vectors and deliberate bug mutations (negative controls), and pinned via `nix develop --no-update-lock-file -c ael pin`.
  - Verifiers never reuse internal product outputs as expected values; they check against independent cryptographic/protocol reference implementations and live PostgreSQL 18 / SQLite instances.
  - Frozen verifiers and pins (`.ael/ael.pins`) must never be modified in the same pull request as product code (`pkg/**`, `ts/**`); `tools/evidence` enforces this boundary mechanically. Never weaken oracles or narrow test coverage during implementation.
- **Real Entry-Point Verification**: Do not stop at `--help` or isolated mocks. Run `nix develop --no-update-lock-file -c tools/verify all` to exercise the compiled Blood HTTP server, CLI, SQLite, PostgreSQL 18, and generated TypeScript client end to end.
- **Single Canonical Path**: Replace superseded internal paths and all callers together without leaving compatibility shims or dead fallbacks.
- **Independent Pre-Merge Review**: Every merge into `main` requires passing `nix develop --no-update-lock-file -c tools/verify all` on the latest HEAD SHA (plus GitHub Actions `verify.yml` once a dedicated runner is enabled) as well as fresh-context `review` and `scope-review`.
