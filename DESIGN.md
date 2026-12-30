# blood-auth 基本設計仕様

Status: normative

本書は `zerolith-inc/blood-auth` のパッケージ境界、エフェクト・プラグイン合成契約、暗号・セッション仕様、DB スキーマ IR、初期公式10プラグインの HTTP / データ契約、TypeScript SDK 生成マニフェスト、および独立検証ハーネス接続プロトコルを定義する。

---

## 1. パッケージ構成と依存境界

単一リポジトリ内の Blood ワークスペース（`workspace.blood`, `toolchain: "0.0.26"`）と TypeScript パッケージ（`ts/client`）で構成する。

| コンポーネント | パス | FFI | 責務と依存境界 |
|---|---|---|---|
| `auth_core` | `pkg/auth` | 禁止 | User / Session / Account / Verification、トークンハッシュ、AEAD Cookie キャッシュ、CSRF 検証、`Catalog` プラグイン合成、宣言的スキーマ IR・プラグイン別マイグレータ、`http.App` マウント・認可ガード、`AuthManifest` JSON 出力。`pkg/plugins`・`pkg/openssl` への依存を禁止 |
| `auth_plugins` | `pkg/plugins` | 禁止 | 公式10プラグイン（`email-password`, `oauth`, `magic-link`, `two-factor`, `passkey`, `organization`, `team`, `role`, `api-key`, `sso`）。`pkg/auth` の `pub` API と公式 `http` / `sql` / `crypto` / `jwt` / `ratelimit` のみに依存し、Core の `priv` 実装には一切触れない |
| `auth_openssl` | `pkg/openssl` | `allow_ffi: true` | Linux / macOS 向け OpenSSL 3 (`libcrypto`) ＋ RFC 9106 Argon2id C11 バインディング（`std.Unsafe` ゼロ）。`crypto.Crypto`・`auth.PasswordHasher`・`auth.AsymmetricVerifier` の本番 `layer` を提供 |
| `auth_cli` | `pkg/cli` | なし（root `provide` のみ） | `blood-auth` CLI（`manifest`, `generate-sql`, `migrate`, `generate-client`, `crypto-probe`, `serve`） |
| `ts_client` | `ts/client` | — | `fetch` ベースのゼロ重依存クライアントランタイム、`AuthManifest` からの TypeScript 型付きクライアントコード生成、WebAuthn ブリッジ、SolidJS / React 連携 |

---

## 2. エフェクト・プラグイン合成と Capability 認可

### 2.1 `auth.Catalog` ラッピング `layer` と `bundle`

Blood には `dyn Trait` がなく保持クロージャ（`fn(T) -> R`）も環境をキャプチャできないため、各プラグインは `auth.Catalog` サービスに対するラッピング `layer` として実装し、アプリケーション側では `bundle` で合成する。

- ベースレイヤ `auth.Core(config)` が `core` スキーマ（バージョン管理付き）と基本エンドポイント（`GET /session`, `POST /sign-out`, `GET /manifest` 開発用任意公開）を提供する。
- 各プラグインレイヤ `layer <plugin>.Plugin(cfg): auth.Catalog needs { auth.Catalog, ... }` は自身の `PluginMeta`・`PluginSchema`・`Vec<PluginEndpoint>`・ライフサイクルフックを上流へ連結し、リクエスト時に自身のルートを処理して未一致分を内側の `auth.Catalog` に委譲する。
- プラグイン間依存（例: `team` → `organization.Service`、`role` → `organization.Service`、`sso` → `organization.Service`）および外部機能依存（例: `magic_link` → `auth.Mailer`、`passkey` → `auth.AsymmetricVerifier`）は `layer` の `needs` に宣言し、構成漏れをコンパイル時の `missing_provider` で検出する。

### 2.2 偽造不能な認証・認可 Capability

以下のサービスの実装レイヤ構築子は各パッケージ内 `priv` とし、検証ガードを通過したスコープ内でのみ `provide` する。

- `auth.ActorContext`: リクエストの認証主体 `Actor` を保持する。
  - `Actor.BrowserSession { user: User, session: Session }`（Cookie 由来。状態変更メソッドでは CSRF 検証必須）
  - `Actor.BearerSession { user: User, session: Session }`（`Authorization: Bearer` 由来）
  - `Actor.ApiKey { key: ApiKeyPrincipal, owner_user_id: str, org_id: Option<str>, scopes: Vec<str> }`（`X-API-Key` 由来）
- `auth.SignedIn`: 有効な確定済みセッション（`pending_2fa` ではない）または有効な `ApiKey` を証明する。
- `auth.StepUp`: 現在のセッションが MFA（`two-factor` TOTP / Recovery または `passkey` User Verification `uv=true`）を通過済み、かつ `step_up_max_age_ms` 以内であることを証明する（`ApiKey` では満たせない）。
- `org.MemberContext` / `org.Can`: 対象 `org_id` の有効メンバーであり、要求された権限（`"resource:action"` または型付き `Permission`）を保持していることを証明する。`Actor.ApiKey` の場合は **「API キーの `scopes`」と「対象組織でのメンバー権限」の積集合（最小権限）** で判定する。

---

## 3. 暗号・トークン・セッション・CSRF 仕様

### 3.1 暗号抽象（`PasswordHasher` / `AsymmetricVerifier` / `crypto.Crypto`）

1. **`auth.PasswordHasher` サービス**
   - `hash(password: [u8]) -> str fails { auth.CryptoError }`: PHC 文字列を返す。本番既定は RFC 9106 Argon2id（`$argon2id$v=19$m=65536,t=3,p=4$<b64_salt>$<b64_tag>`、16B CSPRNG salt、32B tag）。Workers 等の Argon2 非対応環境向けに `$pbkdf2-sha256$i=600000$<b64_salt>$<b64_tag>` レイヤも提供する。
   - `verify(password: [u8], phc: str) -> PasswordVerify fails { auth.CryptoError }`: 定数時間比較により `Valid` / `NeedsRehash`（アルゴリズムまたはコストが現在設定未満で一致）/ `Invalid` を返す。128 バイト超のパスワードや不正パラメータ上限超えは DoS 防止のため定数上限で拒否する。
2. **`auth.AsymmetricVerifier` サービス**
   - `verify_es256(pub_xy_or_sec1: [u8], msg: [u8], sig_der_or_p1363: [u8]) -> bool`（NIST P-256 + SHA-256）
   - `verify_rs256(n: [u8], e: [u8], msg: [u8], sig: [u8]) -> bool`（RSASSA-PKCS1-v1_5 + SHA-256）
   - `verify_ps256(n: [u8], e: [u8], msg: [u8], sig: [u8]) -> bool`（RSASSA-PSS + SHA-256）
   - Ed25519 は `crypto.Crypto.ed25519_verify` を利用する。
3. **トークン保存と暗号化**
   - セッショントークン（32B CSPRNG base64url, `ses_tok_...`）、API キー秘密部（`<prefix><id>_<secret>` の `<secret>` 部）、Magic Link、メールアドレス検証トークン、パスワードリセットトークン、OAuth `state`、2FA チャレンジトークン、2FA リカバリーコード、WebAuthn 登録・認証チャレンジ、組織招待トークン、SSO ドメイン検証トークンは **平文で DB に一切保存せず、SHA-256 ダイジェスト（64文字小文字 hex）のみを保存** する。
   - OAuth `access_token` / `refresh_token` および 2FA TOTP シークレットは AES-256-GCM（12B CSPRNG nonce、`enc:v1:<key_id>:<b64url(nonce || ciphertext || tag)>`）で暗号化し、AAD に用途・テーブル・レコード所有者 ID（例: `blood-auth.totp.v1|<user_id>`）を束縛してレコード間差し替えを防止する。

### 3.2 セッションと短命暗号化 Cookie キャッシュ

- **セッション Cookie**:
  - HTTPS（既定）: `__Host-auth.session_token`（`HttpOnly; Secure; SameSite=Lax; Path=/`、`Domain` 属性なし）
  - ローカル HTTP 開発明示許可時（`allow_insecure_http: true`）のみ: `auth.session_token`（`HttpOnly; SameSite=Lax; Path=/`）
- **ヘッダ優先順位（Confused-Deputy 防止）**:
  - `X-API-Key` が存在する場合は API キー認証のみを試行し、失敗時は Cookie へフォールバックせず `401` を返す。
  - `Authorization: Bearer <token>` が存在する場合は Bearer セッション（または OAuth / API トークン）のみを試行し、失敗時は Cookie へフォールバックせず `401` を返す。
- **短命暗号化 Cookie キャッシュ（Core 標準仕様、`session_cookie_cache_ttl_ms` > 0 で有効、推奨既定 300,000ms = 5分）**:
  - Cookie 名: `__Host-auth.session_data`（開発 HTTP 時は `auth.session_data`）
  - ワイヤ形式: `v1.<key_epoch>.<base64url_nopad(12B_nonce || ciphertext || 16B_tag)>`
  - 暗号形式: AES-256-GCM、`key = HMAC-SHA256(master_secret, "blood-auth.session-cache.key.v1|epoch:<key_epoch>")`。
  - **AAD**: `"blood-auth.session-cache.v1|<cookie_name>|<key_epoch>|<session_token_sha256>"`。これにより **`session_token` と対にならない `session_data` 単体奪取や別セッションとの組み合わせは必ず復号失敗する**。
  - ペイロード JSON: `{ "session": {...}, "user": {...}, "plugins": {...}, "cached_at_ms": i64, "cache_expires_at_ms": i64 }`（ただし `cache_expires_at_ms <= session.expires_at_ms`）。
  - **厳格失効境界**: `GET /session` 等の通常読み取りのみ有効期限内のキャッシュヒットで DB クエリを省略できる（`?fresh=1` 指定時は DB 強制参照）。一方、サインアウト、パスワード変更・リセット、セッション失効、2FA 設定・検証、Passkey 追加・削除、組織メンバー・ロール変更、API キー発行・失効、および `StepUp` 要求操作は **必ずキャッシュをバイパスして DB の最新行を検証** し、状態更新後にキャッシュ Cookie を再発行または破棄する。
- **CSRF 保護**:
  - `Actor.BrowserSession` かつ状態変更メソッド（`POST`, `PUT`, `PATCH`, `DELETE`）では、`Origin` ヘッダが存在し、かつ `trusted_origins` のいずれかと完全一致することを必須とする（`Origin` 欠落時または不一致時は `403 csrf_rejected`）。`Bearer` / `ApiKey` リクエストは Cookie を使わないため対象外。

---

## 4. 宣言的スキーマ IR・データ型・マイグレータ

### 4.1 PostgreSQL / SQLite 共通型マッピング

`pkg/sql` の `sql.Val` 上で単一のクエリ文字列・デコーダを PostgreSQL 18 と SQLite で完全共有するため、以下の論理型のみをスキーマ IR に持つ。

| スキーマ IR 論理型 | Blood 型 | PostgreSQL 型 | SQLite 型 | 備考 |
|---|---|---|---|---|
| `Id` | `str` | `TEXT` | `TEXT` | `<prefix>_<sortable_hex_random>`（例: `usr_...`, `ses_...`, `org_...`） |
| `Text` | `str` | `TEXT` | `TEXT` | UTF-8 検証済み文字列 |
| `Int64` | `i64` | `BIGINT` | `INTEGER` | カウンタ・Unix epoch ミリ秒（`*_at_ms`） |
| `Bool` | `bool` | `BOOLEAN` | `INTEGER` | `0`/`1`、`sql.Val.as_bool` で共通デコード |
| `Bytes` | `Vec<u8>` | `BYTEA` | `BLOB` | 公開鍵・バイナリデータ |

### 4.2 Core テーブルとプラグイン別マイグレーション台帳

- **マイグレーション台帳**: `auth_migrations (plugin_id TEXT NOT NULL, version BIGINT NOT NULL, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at_ms BIGINT NOT NULL, PRIMARY KEY (plugin_id, version))`
  - プラグイン依存グラフをトポロジカルソート（閉路・未解決依存は拒否）し、未適用バージョンのみをトランザクション単位で適用する。
  - 適用済み `(plugin_id, version)` の `checksum`（正規化 DDL の SHA-256）が変化していた場合は `MigrationMismatch` で即座に失敗させる。
- **Core テーブル（`plugin_id = "core"`, `version = 1`）**:
  - `auth_users (id TEXT PRIMARY KEY, email TEXT NOT NULL, email_normalized TEXT NOT NULL UNIQUE, email_verified BOOL NOT NULL DEFAULT FALSE, name TEXT NOT NULL, image TEXT, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL)`
  - `auth_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE, expires_at_ms BIGINT NOT NULL, ip_address TEXT, user_agent TEXT, mfa_verified_at_ms BIGINT, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL)`
  - `auth_accounts (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, provider_id TEXT NOT NULL, account_id TEXT NOT NULL, password_hash TEXT, access_token_enc TEXT, refresh_token_enc TEXT, access_token_expires_at_ms BIGINT, scope TEXT, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL, UNIQUE(provider_id, account_id))`
  - `auth_verifications (id TEXT PRIMARY KEY, identifier TEXT NOT NULL, kind TEXT NOT NULL, target_id TEXT, token_hash TEXT NOT NULL UNIQUE, payload_json TEXT, expires_at_ms BIGINT NOT NULL, consumed_at_ms BIGINT, created_at_ms BIGINT NOT NULL)`
- **Core 拡張カラム**: プラグインは `ColumnPatch` により `auth_users` または `auth_sessions` にカラムを追加できる（`auth_users.two_factor_enabled BOOL NOT NULL DEFAULT FALSE`, `auth_sessions.org_active_id TEXT`, `auth_sessions.team_active_id TEXT`）。

---

## 5. 公式10プラグイン仕様（`/api/auth` 配下）

全エンドポイントは JSON 入出力（OAuth / SAML リダイレクトコールバックを除く）とし、エラー時は統一 JSON `{ "error": { "code": "<snake_case>", "message": "..." } }` と適切な HTTP ステータス（`400`, `401`, `403`, `404`, `409`, `422`, `429`）を返す。

1. **`email-password`**
   - `POST /email-password/sign-up`: `{ email, password, name }` → User + Account(`provider_id="credential"`) + Session 作成（`require_email_verification` 有効時は検証メール送出）
   - `POST /email-password/sign-in`: `{ email, password }` → `two_factor_enabled` の場合は `{ two_factor_required: true, challenge_token }`（フルセッション未発行）、それ以外は Session + Set-Cookie 発行（`NeedsRehash` 時は透過再ハッシュ保存）
   - `POST /email-password/send-verification` / `POST /email-password/verify-email`: `{ token }` 単一消費で `email_verified = true`
   - `POST /email-password/forgot-password` / `POST /email-password/reset-password`: `{ token, new_password }` 単一消費でパスワード更新 ＋ **当該ユーザーの既存全セッション失効**
   - `POST /email-password/change-password`: 認証済み＋現パスワード照合＋他セッション失効＆現セッションローテーション

2. **`oauth`**
   - `POST /oauth/authorize`: `{ provider, redirect_uri?, scopes? }` → PKCE `S256` `code_verifier` + `state` + OIDC `nonce` を `auth_verifications` に SHA-256 束縛保存し `{ authorization_url, state }` を返却
   - `POST /oauth/callback`（および `GET /oauth/callback/{provider}`）: `{ provider, code, state }` → `state` 単一消費検証、トークンエンドポイント交換（`code_verifier` 送出）、OIDC `id_token` JWKS 署名・`iss`/`aud`/`exp`/`nonce` 検証、ユーザー情報取得。既存メールアドレスとの自動リンクは **`email_verified == true` の場合のみ許可** し、未検証メールによる既存アカウント乗っ取りを拒否する。

3. **`magic-link`**
   - `POST /magic-link/send`: `{ email, redirect_uri? }` → ユーザー列挙防止のため存在有無に関わらず同一 `200 { sent: true }` 形状を返し、`Mailer` 経由で単一消費トークンを送出
   - `POST /magic-link/verify`: `{ token }` → 原子的に単一消費し、`email_verified = true` 更新＋セッション発行（2FA 有効時は `pending_2fa` チャレンジへ遷移）

4. **`two-factor`**
   - テーブル: `auth_two_factors (user_id TEXT PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE, secret_enc TEXT NOT NULL, last_totp_step BIGINT NOT NULL, enabled_at_ms BIGINT)`, `auth_recovery_codes (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, code_hash TEXT NOT NULL UNIQUE, used_at_ms BIGINT)`
   - Core 拡張: `auth_users.two_factor_enabled BOOL NOT NULL DEFAULT FALSE`
   - `POST /two-factor/setup`: `SignedIn` 必須 → AES-256-GCM 暗号化 TOTP シークレット仮保存＋ `{ secret, otpauth_uri, recovery_codes }`（Base32 `secret`、`otpauth://` URI、10個の単一消費リカバリーコード平文を一度限り）を返却
   - `POST /two-factor/enable`: `{ code }` → 初回 TOTP 検証成功で `two_factor_enabled = true` 化＋ `last_totp_step` 記録
   - `POST /two-factor/verify-totp`: `{ challenge_token, code }` → RFC 6238（30秒窓、`±1` step 許容）かつ **`step > last_totp_step` を原子的に更新して同一窓リプレイを拒否** し、`mfa_verified_at_ms = now` の本セッションを発行
   - `POST /two-factor/verify-recovery`: `{ challenge_token, recovery_code }` → 単一消費で本セッション発行
   - `POST /two-factor/disable`: `SignedIn` + `StepUp` 必須

5. **`passkey` (WebAuthn)**
   - テーブル: `auth_passkeys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, name TEXT NOT NULL, credential_id TEXT NOT NULL UNIQUE, public_key_cose BYTEA/BLOB NOT NULL, alg BIGINT NOT NULL, sign_count BIGINT NOT NULL, backed_up BOOL NOT NULL, transports TEXT NOT NULL, created_at_ms BIGINT NOT NULL, last_used_at_ms BIGINT)`
   - `POST /passkey/register/options` & `POST /passkey/register/verify`: `SignedIn` 必須。単一消費チャレンジ検証、`clientDataJSON`（`type == "webauthn.create"`, `origin` 完全一致, `challenge` 一致）、`authenticatorData`（`rpIdHash == SHA256(rp_id)`, `UP` ビット必須）、COSE 公開鍵抽出（`ES256 = -7`, `EdDSA = -8`, `RS256 = -257`）保存
   - `POST /passkey/authenticate/options` & `POST /passkey/authenticate/verify`: `type == "webauthn.get"`, `origin`, `challenge`, `rpIdHash`, `UP`（および設定に応じた `UV`）、`AsymmetricVerifier` による `authenticatorData || SHA256(clientDataJSON)` 署名検証、**`sign_count` 単調増加検査（クローン検知時は拒否）**、`UV` 成立時は `mfa_verified_at_ms = now`（`StepUp` 付与）でセッション発行
   - `GET /passkey/list` & `POST /passkey/delete`（`StepUp` 必須）

6. **`organization`**
   - テーブル: `auth_organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE, created_at_ms BIGINT NOT NULL)`, `auth_members (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES auth_organizations(id) ON DELETE CASCADE, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, roles_json TEXT NOT NULL, created_at_ms BIGINT NOT NULL, UNIQUE(org_id, user_id))`, `auth_invitations (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES auth_organizations(id) ON DELETE CASCADE, email_normalized TEXT NOT NULL, role TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, inviter_user_id TEXT NOT NULL, expires_at_ms BIGINT NOT NULL, accepted_at_ms BIGINT, revoked_at_ms BIGINT)`
   - Core 拡張: `auth_sessions.org_active_id TEXT`
   - エンドポイント: `POST /organization/create`（作成者を `owner` として登録しアクティブ組織に設定）、`GET /organization/list`、`POST /organization/set-active`（メンバーシップ検証後に `auth_sessions.org_active_id` 更新）、`POST /organization/invite`、`POST /organization/accept-invite`、`GET /organization/members`、`POST /organization/remove-member`（対象メンバーの同組織チーム所属とアクティブ組織状態も連動解除）

7. **`team`**（`organization` 依存）
   - テーブル: `auth_teams (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES auth_organizations(id) ON DELETE CASCADE, name TEXT NOT NULL, slug TEXT NOT NULL, created_at_ms BIGINT NOT NULL, UNIQUE(org_id, slug))`, `auth_team_members (id TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES auth_teams(id) ON DELETE CASCADE, org_id TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, created_at_ms BIGINT NOT NULL, UNIQUE(team_id, user_id))`
   - Core 拡張: `auth_sessions.team_active_id TEXT`
   - エンドポイント: `POST /team/create`、`GET /team/list`、`POST /team/add-member`（**対象ユーザーが同一 `org_id` の `auth_members` に存在しない場合は `403` で拒否**）、`POST /team/remove-member`、`POST /team/set-active`

8. **`role`**（`organization` 依存、RBAC）
   - テーブル: `auth_org_roles (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES auth_organizations(id) ON DELETE CASCADE, name TEXT NOT NULL, permissions_json TEXT NOT NULL, created_at_ms BIGINT NOT NULL, UNIQUE(org_id, name))`
   - 組み込みロール（`owner`, `admin`, `member`）のコード定義権限マップと、組織ごとの DB カスタムロールを統合評価する。
   - エンドポイント: `POST /role/create`、`POST /role/update`、`POST /role/assign`、`POST /role/check`（`{ org_id, permission }` → `{ allowed: bool }`）

9. **`api-key`**
   - テーブル: `auth_api_keys (id TEXT PRIMARY KEY, name TEXT NOT NULL, key_prefix TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, owner_user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, org_id TEXT, scopes_json TEXT NOT NULL, rate_limit_max BIGINT, rate_limit_window_ms BIGINT, expires_at_ms BIGINT, revoked_at_ms BIGINT, last_used_at_ms BIGINT, created_at_ms BIGINT NOT NULL)`
   - エンドポイント: `POST /api-key/create`（平文キー `<prefix><id>_<secret>` を一度だけ返却、DB の `key_hash` には秘密部の SHA-256 ダイジェストのみ保存）、`GET /api-key/list`（秘密部非含有）、`POST /api-key/revoke`、`POST /api-key/verify`
   - レート制限設定があるキーは時間窓あたりのリクエスト上限超過時に `429 rate_limited` を返す。

10. **`sso`**（Enterprise OIDC & SAML 2.0、`organization` 依存）
    - テーブル: `auth_sso_providers (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES auth_organizations(id) ON DELETE CASCADE, kind TEXT NOT NULL, domain TEXT NOT NULL UNIQUE, domain_verified BOOL NOT NULL DEFAULT FALSE, domain_token_hash TEXT, oidc_issuer TEXT, oidc_client_id TEXT, oidc_client_secret_enc TEXT, oidc_jwks_json TEXT, saml_entity_id TEXT, saml_sso_url TEXT, saml_idp_cert_pem TEXT, saml_sp_acs_url TEXT, default_role TEXT NOT NULL, created_at_ms BIGINT NOT NULL)`, `auth_sso_replay (assertion_id TEXT PRIMARY KEY, provider_id TEXT NOT NULL REFERENCES auth_sso_providers(id) ON DELETE CASCADE, expires_at_ms BIGINT NOT NULL)`
    - エンドポイント:
      - `POST /sso/register`（組織 `owner`/`admin` 必須、初期 `domain_verified = false`）
      - `POST /sso/verify-domain`（ドメイン検証トークン照合後に `domain_verified = true` 化。**未検証ドメインでは自動 SSO ルーティングおよび JIT 組織参加を一切許可しない**）
      - `POST /sso/authorize`（メールアドレスまたは `domain` から検証済み SSO プロバイダを解決し OIDC / SAML AuthnRequest URL を生成）
      - `POST /sso/oidc/callback`（OIDC `state` + PKCE + `id_token` 署名・クレーム検証 ＋ メールドメイン一致検証 ＋ JIT `auth_members` 登録）
      - `POST /sso/saml/acs`（SAMLResponse Base64 検証: Exclusive XML Canonicalization `xml-exc-c14n#` 上での RSA-SHA256 Enveloped 署名検証 ＋ **XML Signature Wrapping (XSW) 防御**として単一 `<Assertion>`・署名 `<Reference URI="#<AssertionID>">` 完全一致・重複 ID 拒否・`Destination` / `Recipient` / `Audience` / ISO 8601 UTC `xs:dateTime` 形式の `NotBefore` / `NotOnOrAfter` / `auth_sso_replay` 単一消費検証 ＋ メールドメイン一致検証 ＋ JIT `auth_members` 登録）

---

## 6. `AuthManifest` と TypeScript SDK 生成

Blood 側の構成から以下の JSON（`schema_version: 1`）を出力する。

```json
{
  "schema_version": 1,
  "base_path": "/api/auth",
  "plugins": ["email-password", "oauth", "passkey", "organization"],
  "session_extensions": {
    "organization": {
      "fields": {
        "active_org_id": { "type": "string", "nullable": true },
        "active_team_id": { "type": "string", "nullable": true }
      }
    }
  },
  "endpoints": [
    {
      "id": "emailPassword.signUp",
      "namespace": "emailPassword",
      "action": "signUp",
      "method": "POST",
      "path": "/email-password/sign-up",
      "request_fields": [
        { "name": "email", "type": "string", "required": true },
        { "name": "password", "type": "string", "required": true },
        { "name": "name", "type": "string", "required": true }
      ],
      "response_fields": [
        { "name": "user", "type": "User", "required": true },
        { "name": "session", "type": "Session", "required": true },
        { "name": "token", "type": "string", "required": true }
      ]
    }
  ]
}
```

- `ts/client` のコード生成器は `AuthManifest` を入力として、**有効な `plugins` に対応する名前空間メソッドと `Session.plugins` 拡張型のみを持つ TypeScript モジュール** を出力する。
- 無効なプラグインのメソッド呼び出しやセッション拡張フィールド参照は TypeScript コンパイルエラー（`tsc --noEmit`）となる。
- SolidJS（`createAuthSolid`）および React（`createAuthReact`）連携は、外部 UI ライブラリに依存しない薄いリアクティブセッションストア購読を提供する。

---

## 7. 独立検証ハーネス接続プロトコル（Adapter Contract）

`tools/verify` は以下の固定インターフェースを通じて製品実装を外部から観測する。

1. `workspace.blood` が存在しない段階では、形式仕様（Lean 4, Z3, Alloy 6, TLA+）および独立参照オラクル・負例（変異）検査を実行し、`target/evidence/report.json` の `product` を `"unassessed"` と記録する。
2. `workspace.blood` が存在する段階では、`tools/verify` は以下をすべて実行し、1件でも欠落または失敗があれば終了コード非ゼロで失敗する（全件合格時のみ `product: "verified"`）：
   - Blood ワークスペース全体の `blood check`・`blood lint`・`blood test`・`blood test --release`、および `pkg/auth`・`pkg/plugins` に `allow_ffi` / `ffi` / `std.Unsafe` が混入していないことの静的境界検査
   - `ts/client` の `pnpm run check`（`tsc --noEmit` + `oxlint` + `oxfmt --check` + `fallow dead-code` + `vitest run`）
   - `pkg/cli` からビルドした `blood-auth` バイナリの以下のサブコマンドを通じた外部オラクル照合：
     - `blood-auth crypto-probe`: 標準入力の JSON Lines ベクタ（PHC Argon2id/PBKDF2, 128B パスワード上限・コスト上限超過時の `"Rejected"` 応答, AES-256-GCM AAD, ES256, Ed25519, RS256, PS256）を `pkg/openssl` で処理し独立暗号オラクルと照合
     - `blood-auth manifest --preset <core_ep|b2b_only|full_10>`: マニフェスト出力と TypeScript 型生成（有効/無効プラグインのコンパイル時型検査）
     - `blood-auth generate-sql` / `blood-auth migrate`: **SQLite** と一時起動した実 **PostgreSQL 18** の双方に対する段階的プラグイン追加マイグレーション・改ざん検知・制約等価性検査
     - `blood-auth serve --preset full_10 --db <sqlite://...|postgres://...> --port <PORT> --config <PATH>`: 実 TCP HTTP サーバー（`/api/auth/*` ＋ 保護サンプル API `/api/app/public`, `/api/app/me`, `/api/app/step-up`, `/api/app/orgs/{org_id}/projects`）を起動し、SQLite と PostgreSQL 18 の両エンジン上で全10プラグインの正例・攻撃負例・単一消費トークン並列競合・平文非保存 DB 監査・生成 TypeScript SDK からの実 HTTP E2E を照合する。
