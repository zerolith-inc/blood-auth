# blood-auth

Blood 公式スタック（`pkg/http`・`pkg/sql`・`pkg/crypto`）に準拠した、UI を持たないフルスタック認証・認可フレームワーク（Blood バックエンド ＋ 自動生成 TypeScript SDK）。

## 開発と検証の原則

- **製品と境界**: バックエンド本体と CLI は Blood（`0.0.26`）で実装し、フロントエンド SDK は TypeScript 7（`pnpm`・`oxlint`・`oxfmt`・`fallow`・Vitest）で実装する。
- **FFI 境界の厳守**: `pkg/auth`（Core）および `pkg/plugins`（公式10プラグイン）は FFI ゼロ（`ffi`・`allow_ffi`・`extern service`・`std.Unsafe` 禁止）を保つ。公式プラグインはサードパーティーと同じく `pkg/auth` の公開 API のみを使って実装し、ネイティブ暗号バインディングは `pkg/openssl`（`caps: []`、`std.Unsafe` ゼロ）に隔離する。
- **検証先行**:
  - 仕様・不変条件・検証器の変更は [.ael/system.k](.ael/system.k) と独立検証器（`formal/`・`verification/`）で先に定義し、正例と意図的な誤り（負例・変異）の双方で検査力を確認してから `nix develop --no-update-lock-file -c ael pin` で固定する。
  - 検証器は製品内部の計算結果を期待値として流用せず、独立した暗号・プロトコル参照実装および実 PostgreSQL 18 / SQLite をオラクルとする。
  - 承認済みの検証器・ピン（`.ael/ael.pins`）と製品実装（`pkg/**`・`ts/**`）を同一 PR に混在させない（`tools/evidence` が機械検査する）。実装中にオラクルを弱めたり検査範囲を狭めたりしない。
- **実入口での検証**: `--help` やモック単体で済ませず、`nix develop --no-update-lock-file -c tools/verify all` で実際のコンパイル済み Blood HTTP サーバー・CLI・SQLite・PostgreSQL 18・生成済み TypeScript クライアントを通して検証する。
- **単一の正規パス**: 不要になった内部パスは残さず呼び出し側ごと一括で置換する。
- **独立レビュー**: `main` へのマージ前に最新 HEAD SHA 上での `nix develop --no-update-lock-file -c tools/verify all`（および専用 self-hosted ランナー登録後は GitHub Actions `verify.yml`）の通過と、独立コンテキストの `review` および `scope-review` を必須とする。
