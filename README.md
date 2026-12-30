# blood-auth

Blood 公式スタック（`pkg/http`・`pkg/sql`・`pkg/crypto`）向けのフルスタック認証・認可フレームワークと自動生成 TypeScript SDK です。UI は持たず、Core と公式10プラグインを同一の公開プラグイン API（`auth.Catalog` ラッピング `layer` ＋ `bundle`）で構成します。

詳細な設計とプロトコル契約は [DESIGN.md](DESIGN.md)、開発・検証ルールは [AGENTS.md](AGENTS.md)、要件と検証器の束縛は [.ael/system.k](.ael/system.k) に定義しています。

## 検証コマンド

Linux x86-64 と Nix flakes を使用します。

```sh
nix develop --no-update-lock-file -c tools/verify quick
nix develop --no-update-lock-file -c tools/verify all
nix develop --no-update-lock-file -c tools/verify stress
```

| スイート | 実行範囲 |
|---|---|
| `quick` | AEL 厳格検査（`ael check --strict`）、ピン台帳照合（`tools/evidence`）、`actionlint`、`shellcheck`、形式モデル検査（Lean 4・Z3・Alloy 6）、全検証器の正例＋変異負例（SQLite / 参照オラクル） |
| `all` | `quick` に加え、TLA+（TLC）セッション・キャッシュ・単一消費トークン競合モデル検査、実 PostgreSQL 18 と SQLite の差分マイグレーション検査、TypeScript 7 型生成検査、および（`workspace.blood` 存在時）コンパイル済み Blood 製品サーバー・CLI・生成 TS SDK の全 E2E 検査 |
| `stress` | `all` のプロパティ生成試行・並列トークン競合スケジュール・暗号境界ファジングを拡大して実行 |

実行結果は `target/evidence/report.json` と `target/evidence/obligations.json` に出力されます。

## 固定した不変条件（V0〜V6）

| ID | 対象 | 形式検証・独立オラクル |
|---|---|---|
| `V0` `evidence_integrity` | 検証ピン固定、負例（変異）検出義務、検証と実装の PR 分離 | AEL (`ael check --strict`), `tools/evidence` |
| `V1` `crypto_and_secrets` | 平文トークン DB 非保存（SHA-256）、PHC パスワード再ハッシュ判定、AES-256-GCM 用途別 AAD 束縛、FFI 境界分離 | Z3 (`TokenSecurity.smt2`), Python `cryptography` RFC オラクル (`verification/crypto`) |
| `V2` `session_cache_and_csrf` | `__Host-` セッション Cookie、5分 TTL 暗号化 Cookie キャッシュのトークン束縛と厳格操作での即時 DB 検証、CSRF `Origin` 検査、単一消費トークン競合安全性 | TLA+ TLC (`SessionLifecycle.tla`), 並列競合・CSRF 検証器 (`verification/session`) |
| `V3` `authn_protocols` | `email-password`（リセット時全セッション失効）、`oauth`（PKCE S256・未検証メール乗っ取り防止）、`magic-link`、`two-factor`（RFC 6238 同一窓リプレイ拒否・`StepUp`）、`passkey`（WebAuthn COSE 署名・`rpIdHash`・`sign_count` クローン検知） | 実暗号セレモニーオラクル (`verification/protocols`) |
| `V4` `multitenant_rbac_and_enterprise` | `organization`・`team`・`role` テナント分離、`api-key` 最小権限積集合（`scopes ∩ member_perms`）・レート制限、`sso`（検証済みドメイン必須・SAML 2.0 XML Signature Wrapping 防御） | Lean 4 (`Capabilities.lean`), Alloy 6 (`MultiTenantRbac.als`), XSW・テナント境界検証器 (`verification/tenancy`) |
| `V5` `schema_and_migrations` | 共通スキーマ IR、プラグイン依存トポロジカル順マイグレーション、チェックサム改ざん拒否、PostgreSQL 18 / SQLite 挙動等価性 | Lean 4 (`MigrationOrder.lean`), PostgreSQL 18 & SQLite 差分検証器 (`verification/schema`) |
| `V6` `sdk_and_codegen` | `AuthManifest` 単一情報源、有効プラグイン限定の TypeScript 型・クライアント生成、SolidJS / React セッション同期 | TypeScript 7 (`tsc --noEmit`) 正負型検査・E2E (`verification/sdk`) |
