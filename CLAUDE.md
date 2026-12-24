# ghmint アーキテクチャガイド

## 概要

任意の OIDC プロバイダーが発行した ID Token を受け取り、Rego ポリシーで検証した上で GitHub App Installation Access Token を発行する STS (Security Token Service)。

### OSS としての性質

このリポジトリは以下の二面性を持つ:

- **pluggable ライブラリ**: `Signer`・`Verifier`（+`PolicyStore`）・`Logger` を差し替えて用途に合った STS を構築できる
- **リファレンス実装**: 開発者自身が使うための実装。以下の4点が固定される:
  - Google Cloud 上で動作する
  - ポリシーは各リポジトリで管理される（集中管理ではない）
  - ポリシー言語は Rego
  - GitHub App の秘密鍵は Google Cloud KMS で管理される

### コアとして差し替え不可のもの

OIDC ID Token の検証（署名・`aud`・`exp`・`iat`）はフレームワークのコアであり、インターフェース化しない。

#### audience について

`aud` の検証には STS 自身のホスト名を使う。これは、別の STS に向けて発行されたトークンを誤処理しないためのセキュリティ上の意図による。

## パッケージ責務

| パッケージ | 責務 |
|---|---|
| `pkg/signer` | `Signer` インターフェース定義のみ |
| `pkg/signer/kms` | KMS を使った `Signer` 実装（production 用）。`Close()` で gRPC クライアントを解放する |
| `internal/signer` | ローカル RSA 秘密鍵を使った `Signer` 実装。現在はどこからも使われていない（`main.go` は常に KMS を使う） |
| `internal/oidc` | OIDC JWT 検証（署名・`aud`・`exp`・`iat`）、コア・差し替え不可。discovery は issuer 単位で直列化し、discovery / JWKS 取得は 10 秒タイムアウト付き |
| `pkg/verifier` | `Verifier` インターフェース定義 + `DenialError` 型 |
| `pkg/verifier/rego` | Rego ポリシーを使った `Verifier` 実装。パースは `regocaps.ParseModule`（上限付き）を通し、評価は 5 秒タイムアウト付き |
| `pkg/policystore` | `PolicyStore` インターフェース定義のみ |
| `pkg/policystore/github` | GitHub リポジトリから Rego ファイルを取得する `PolicyStore` 実装。`pkg/installation.Client` を使って認証する |
| `pkg/installation` | GitHub App 認証クライアント。JWT 署名・installation ID・installation token 取得（キャッシュ付き）を提供。`TokenForOwner(ctx, owner) (string, error)` に加え、`IssueToken(ctx, owner, permissions, repositories) (IssueResult, error)` でユーザー向け Installation Access Token を発行する |
| `internal/regocaps` | ポリシーに許可する built-in（`SafeCapabilities`）、ポリシーファイルの上限（`ParseModule`）、ポリシー名とファイルパスの対応（`PolicyPath` / `PolicyName`）、全リポジトリを許可する書き方の判定（`GrantsAllRepositories`）。PR チェックとランタイムの両方が使う |
| `internal/ghlimit` | GitHub API のレート制限への対応（制限中の応答の判定、呼び出しの停止、404 の予算）。`pkg/installation` と `pkg/policystore/github` が使う |
| `internal/webhook` | GitHub `pull_request` webhook を受信し、`.github/ghmint/*.rego` の静的バリデーションを行い、GitHub Checks API で結果を報告する |
| `pkg/app` | サービス全体を束ねる `App` 型。OIDC 検証・Token 発行・HTTP サーバーを内部で構築する。HTTP ハンドラは unexported |
| `tools/gen-permissions` | GitHub REST API OpenAPI spec（`components/schemas/app-permissions`）から `internal/webhook/permissions_gen.go` を生成する |

## 依存関係

```
App (pkg/app)
  ├─ internal/oidc              （OIDC JWT 検証 → Claims 取得、コア）
  ├─ pkg/verifier               （Verifier インターフェース + DenialError）
  └─ pkg/installation           （GitHub App 認証・キャッシュ・Installation Access Token 発行）

main.go が組み立てる実装:
  pkg/signer/kms                → pkg/signer.Signer を満たす
  pkg/installation              → installation.Client を1つ生成し全コンポーネントで共有
  pkg/policystore/github        → pkg/policystore.PolicyStore を満たす（installation.Client を受け取る）
  pkg/verifier/rego             → pkg/verifier.Verifier を満たす
    └─ pkg/policystore/github   （Rego ファイル取得）
  internal/webhook              → WebhookHandler（installation.Client を受け取る）
```

`pkg/installation.Client` は `main.go` で1インスタンスだけ生成し、`pkg/app`（ユーザー向けトークン発行用）・`pkg/policystore/github`・`internal/webhook` に注入する。これにより installation ID・installation token のキャッシュが全コンポーネントで共有される。

### pkg/installation のキャッシュ設計

| エントリ | キャッシュキー | TTL | 用途 |
|---|---|---|---|
| installation ID | `owner` | 60 分 | GitHub App installation の数値 ID |
| plain token | `owner` | `expires_at` - 5 分 | policystore・webhook 用の汎用 API トークン |
| installation 無し | `owner` | 30 秒 | `/users/{owner}/installation` の 404 を記憶するネガティブキャッシュ |
| policy content | `repo:path` | 60 秒 | Rego ファイルのバイト列（`pkg/policystore/github` が管理） |
| policy 無し | `repo:path` | 30 秒 | Contents API の 404 を記憶するネガティブキャッシュ（`pkg/policystore/github` が管理） |

`owner` / `repo` は呼び出し側が任意に指定できるため、キャッシュは次の方針で守る:

- キーの `owner` / `repo` は小文字に正規化する（GitHub の名前は大文字小文字を区別しない）
- 取得できたポリシーと 404 は別のマップに置く（存在しない名前の連打で、実在するポリシーを追い出させない）
- 各マップは 1024 エントリを上限とし、超える場合は期限切れ → 任意のエントリの順に削除する
- 404 は 30 秒だけ記憶し、存在しない owner・ポリシー名の連打で GitHub API のレート制限を消費させない。5xx やネットワークエラーは記憶しない

#### GitHub API のレート制限（`internal/ghlimit`）

ポリシーの取得は、installation 単位のレート制限（毎時 5,000 回から）を、発行済みのトークンすべてと分け合う。404 の記憶だけでは名前を変えながらの連打を防げないため、次の 2 つを加える。どちらもプロセス内の状態で、インスタンスごとに独立している。

- **ミスの予算**: ポリシーの取得が 404 で終わるのは、owner ごとに毎分 20 回まで。使い切っている間は、以前に取得できたポリシーだけを GitHub に問い合わせ、それ以外は呼ばずに deny（warn）する。起動直後のインスタンスでは、攻撃を受けている間、正当なポリシーの初回の取得も拒否されうる。このトレードオフは受け入れている。並行するリクエストは判定をすり抜けるので、同時実行数の分だけ超えることがある
- **制限中は呼ばない**: 403 / 429 がレート制限によるものなら、`Retry-After` または `X-RateLimit-Reset` まで（無ければ 1 分、最長 1 時間）その owner のポリシー取得を止める。その間は `ErrUpstream`。キャッシュが有効なポリシーは使えるが、期限切れのものは使わない（fail-closed）。App 自身のレート制限を使う installation の検索（`/users/{owner}/installation`）も同じ扱いで、こちらは全 owner 共通

存在しない owner 名の連打には、404 の 30 秒の記憶と後者しか効かない。全 owner 共通の予算を置くと、少ないリクエストで無関係な owner の発行を止められてしまうため、置いていない。

#### 内部用 plain token の権限

`TokenForOwner` が返す plain token は `installation.WithTokenPermissions` で権限を絞れる。リファレンス実装（`main.go`）は `default` App に `contents: read` を指定し、webhook 有効時のみ `checks: write` と `pull_requests: read` を加える。GitHub は App が持たない権限の要求を拒否するため、`default` App にはこれらの権限が必要。オプション未指定時は App の全権限（ライブラリ利用時の後方互換）。

installation ID のキャッシュは App 自身の内部操作（`TokenForOwner`）でのみ使う。`IssueToken` は毎回 `/users/{owner}/installation` を引き直す（発行ごとに GitHub API 呼び出しが 1 回増える）。キャッシュは owner の「名前」と installation を結び付けるが、アカウント改名後に旧名を第三者が取得すると、キャッシュが旧アカウントの installation を指したまま、新しい名前の持ち主のリポジトリにあるポリシーでトークンが発行されうるため。引き直した結果 ID が変わっていた場合・404 の場合は、その owner の plain token キャッシュも破棄する。

App を再インストールすると、installation ID が変わり、発行済みのトークンは期限前に無効になる。GitHub がキャッシュを否定したら（キャッシュした ID でのトークン発行が 404、キャッシュしたトークンでの API 呼び出しが 401）、その owner のキャッシュを捨てて 1 回だけやり直す。404 は `TokenForOwner` が自分で処理し、401 は呼び出し側（policystore・webhook）が `InvalidateToken` を呼んで取り直す。破棄するのは、否定された値がまだキャッシュに残っている場合だけ（並行するリクエストが取り直した新しい値を消さない）。

コールドキャッシュ時も JWT 署名（KMS 呼び出し）は1回のみ（installation ID 取得とトークン発行で同一 JWT を再利用）。

#### ユーザー向けトークン発行（`IssueToken`）はキャッシュしない

`/token` エンドポイントで最終的にユーザーへ返す Installation Access Token（`IssueToken` が発行するもの）は **キャッシュされない**。呼び出しのたびに GitHub API を叩いて新しいトークンを取得する。

これは、ユーザーに返すトークンの `permissions` と `repositories` がリクエストごとの Rego 評価結果に基づくため、同一の結果をキャッシュして別リクエストに流用することが正しくないからである。

#### 異なるコンテキスト間でのキャッシュ悪用は不可

plain token（`TokenForOwner`）のキャッシュは `owner` キーで共有されるが、これはポリシーファイルの取得（policystore）や check run の作成（webhook）など **App 自身の内部操作にのみ使う**。ユーザーには返さない。

ユーザー A と B が同じ org に対してリクエストした場合:
- plain token（ポリシーファイル取得用）→ **共有** される（問題なし。App レベルの読み取りであり、ユーザーのアイデンティティと無関係）
- Rego ポリシー評価 → **共有されない**（各リクエストの OIDC クレームで独立して評価）
- ユーザーへ返す permissioned token → **共有されない**（毎回 GitHub API を叩いて発行）

## App API

```go
installClient := installation.New("123456", kmsSigner) // App ID と Signer はここで渡す

cfg := app.Config{
    Audience:       "sts.example.com",
    AllowedIssuers: []string{"https://token.actions.githubusercontent.com"},
    Installation:   installClient,
    Verifier:       regoVerifier,
    Logger:         logger,
    WebhookHandler: webhookHandler, // オプション: nil なら /webhook ルート未登録
    // オプション: ReadTimeout, WriteTimeout, IdleTimeout など
}
a, err := app.New(cfg)
if err != nil {
    // cfg.Validate() の失敗（必須フィールド未設定など）
}
a.Serve(":8080")
```

`App` は「ghmint サービス」そのものを表す型であり、HTTP サーバーに留まらずサービスを構成するコンポーネント全体を束ねる。`app.Config` は `Validate()` メソッドを持ち、`app.New` の内部で呼ばれる。複数フィールドの検証エラーは `errors.Join` でまとめて返す。

`AllowedIssuers` は必須。トークンの検証前に issuer へ discovery を行うため、制限がないと呼び出し側が任意のホストへ HTTPS リクエストを送らせることができる（SSRF）。前段で呼び出し元を制限している場合だけ、明示的に `AllowAnyIssuer: true` とする。

#### シャットダウン

`main.go` の `serve` は、シグナルを受けたら `Shutdown`（処理中のリクエストを最大 6 秒待つ）→ webhook の context をキャンセル → `Handler.Wait()`（中断した check run を最大 3 秒で閉じる）の順で止め、Cloud Run の猶予 10 秒に収める。`http.Server` の `Serve` は `Shutdown` の完了を待たずに戻るので、それだけでプロセスを終了してはならない。

`WebhookHandler` は `http.Handler` として pluggable。`Signer`・`Verifier` と同じ注入パターン。`pkg/app` は `internal/webhook` を import しない。

## HTTP API

### エンドポイント

| メソッド | パス | 説明 |
|---|---|---|
| `GET` | `/healthz` | ヘルスチェック |
| `POST` | `/token` | GitHub App Installation Access Token の発行 |
| `POST` | `/webhook` | GitHub pull_request webhook 受信（`WebhookHandler` が設定されている場合のみ） |

### POST /token

**リクエスト**

```
Authorization: Bearer <oidc-token>
Content-Type: application/json

{
  "scope": "<org> または <org>/<repo>",  // 必須
  "policy": "<ポリシー名>"               // 必須
}
```

**レスポンス（200 OK）**

```json
{
  "token": "ghs_...",
  "expires_at": "2026-04-11T15:00:00Z",
  "permissions": {"contents": "read"},
  "repositories": ["yagihash/app"]   // org/repo フルパス形式
}
```

レスポンスには `Cache-Control: no-store` を付与する。

**エラーレスポンス**

```json
{"error": "<メッセージ>", "code": "<機械可読コード>"}
```

**ステータスコードと `code` 値**

| HTTP | `code` | 状況 |
|---|---|---|
| 400 | `BAD_REQUEST` | リクエストボディが不正 |
| 400 | `MISSING_SCOPE` | `scope` が空 |
| 400 | `MISSING_POLICY` | `policy` が空 |
| 401 | `INVALID_TOKEN` | OIDC トークン無効/期限切れ |
| 403 | `FORBIDDEN` | 発行不可（後述の fail-closed 方針を参照） |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | Content-Type が application/json でない |
| 500 | `INTERNAL_ERROR` | 内部エラー |

#### fail-closed 方針

403 はポリシーが deny した場合だけでなく、ポリシーが存在しない・Rego 構文エラー・必須ルール欠如・`scope=org/repo` なのに `repositories` が defined など、ポリシー起因のあらゆる失敗に統一して使う。
任意の OIDC プロバイダーを受け入れる設計上、有効なトークン保持者がポリシーの存在を列挙できてしまう問題への対策。詳細はサーバーログで確認する。

トークン発行の要求を GitHub が 404（選ばれた App が owner に未インストール）または 422（App が持たない権限やリポジトリの要求）で拒否した場合も、ポリシー起因として 403 にする。それ以外の発行失敗は 500。

`DenialError.Upstream` は GitHub 側の障害（5xx・401・403・429・ネットワークエラーなど）でのみ `true` になり、error レベルで記録する。App が未インストールの owner（404）やポリシーファイル無し（404）は呼び出し側が任意に起こせるため、通常の deny として warn レベルで記録する。

実装上は `Verifier.Verify` が `*verifier.DenialError` を返した場合に 403 を返す。`DenialError` は人間向けの `Reason` フィールドを持ち、サーバーログに記録する。クライアントには理由を開示しない。

```go
// pkg/verifier
type DenialError struct {
    Reason string // サーバーログ用。クライアントには返さない
}
```

### POST /token（RFC 7523 / JWT Bearer グラント）

`Content-Type: application/x-www-form-urlencoded` の場合は RFC 6749 §3.2 のトークンエンドポイント + RFC 7523 §2.1 として動作する。`Content-Type` で RFC 版（form）とレガシー版（JSON）を振り分ける。クライアント認証なし（assertion 自体が資格情報）。

```
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<oidc-token>
&scope=<org>[/<repo>]:<ポリシー名>   // スペースを含まない単一 scope-token
```

拡張パラメータを送れないクライアント（Claude tag の federated agent access 等）のため、ポリシー名は `scope` に含める。最初の `:` で分割し（org/repo 名は `:` を含まないため、policy 名に `:` を含められる）、前半が従来の `scope`（`<org>` / `<org>/<repo>`）、後半が `policy`。空要素・空白・`:` 無しは `invalid_scope`。JSON 版（レガシー）は従来どおり `scope` と `policy` を別フィールドで受け取り、併存させる。

- パラメータはボディのみ有効（クエリは無視）。重複パラメータは `invalid_request`
- 成功: `access_token`, `token_type`(`Bearer`), `expires_in` に加え拡張フィールド `expires_at`・`permissions`・`repositories`。`Cache-Control: no-store` / `Pragma: no-cache`
- エラーは RFC 6749 §5.2 形式 `{"error","error_description"}`。OIDC 検証失敗は `invalid_grant`(400)、scope 不正は `invalid_scope`、未対応 grant は `unsupported_grant_type`、内部エラーは `server_error`(500)
- fail-closed 方針は維持: ポリシー起因の失敗は理由を区別せず `invalid_grant`(400) にまとめる（詳細はサーバーログ）

OIDC 検証〜ポリシー評価〜トークン発行の共通処理は `pkg/app/issue.go` の `server.issue`。

### POST /webhook

`X-Hub-Signature-256` で HMAC-SHA256 署名を検証し、`pull_request` の `opened`/`synchronize`/`reopened` アクションのみ処理する。バリデーションは goroutine で実行し、終わるか 8 秒たつまで待ってから 202 Accepted を返す（GitHub は 10 秒で配信を失敗とみなす）。応答を保留するのは、リクエストの処理中でないインスタンスの CPU を Cloud Run が絞るため。8 秒を超えた分は応答のあとも続く。

`.github/ghmint/` の `.rego` に変更がない PR は check run を作成しない。ポリシーとして検証するのは、`/token` で指定できる `.github/ghmint/<name>.rego` だけ（名前の規則は `regocaps.PolicyName` で policystore と共通）。サブディレクトリの中や `a.b.rego` のような名前のファイルは、取得せずに「ポリシーとして読み込めない」という warning にする。

作成した check run は必ず完了させる。エラー・panic なら `failure`、期限切れなら `timed_out`、シャットダウンなら `cancelled` で閉じ、再実行の方法を summary に書く（`abandonCheckRun`。元の context は終わっているので、独立した 3 秒の context で閉じる）。check run の作成より前の失敗（ファイル一覧の取得など）はログにだけ出る。

**1 回の配信で使う量の上限**: PR を出せる人なら誰でもこの処理を動かせ、GitHub API の呼び出しは `/token` のポリシー取得と同じレート制限（installation 単位で毎時 5,000 回から）を消費する。そのため次の上限を設ける。

| 対象 | 上限 | 超えたとき |
|---|---|---|
| リクエストボディ（署名検証の前に読む量） | 1 MiB | 413 |
| 実行中 + 待機中の検証 | 32 件（同時実行は 4） | 503。検証しない |
| 検証 1 件の時間 | 2 分 | check run を `timed_out` で閉じる |
| PR のファイル一覧 | 5 ページ（500 ファイル）・合計 8 MiB | 一覧の代わりに、head commit の `.github/ghmint/` にある全ポリシーを検証する |
| 検証するポリシーファイル | 20 | check run は `failure`。残りの件数を summary に書く |
| annotation | 50（PATCH 1 回分）、1 件 1,000 バイト | error を優先して残し、総数を summary に書く |
| レート制限の残り | 500 を下回ったら検証しない | ログに出す。残りは `/token` 用に取っておく |

**バリデーション内容**:
1. Rego 構文チェック（`regocaps.ParseModule`）
2. `package ghmint` 宣言の確認
3. `issuer`・`allow`・`permissions` 必須ルールの存在確認
4. `permissions` の key-value 検証（OpenAPI spec 由来のリスト、per-permission の allowed values）。値が定数で書かれたルールのみ対象（条件付きルールや `else` の各分岐も個別に検証）。計算で組み立てる場合は warning
5. `.github` リポジトリ以外のポリシーで `repositories` ルールが定義されていないかの確認
6. `app` ルールが登録済みの App 名か（4 と同じく定数のみ対象）
7. `regocaps.SafeCapabilities()` でのコンパイルチェック。許可されていない built-in の使用は、関数名を明示した error として報告する（許可リストは秘匿情報ではない）
8. `issuer`（文字列）・`allow`（真偽値）の型と、空の `permissions`（定数のみ対象。他の分岐がある場合の空は warning）
9. org スコープのポリシーの `repositories`: 配列か、`owner/repo` 形式か、owner がリポジトリの持ち主と同じか、空配列になる書き方でないか（定数のみ対象。計算で組み立てる場合は warning）
10. ポリシーの大きさの上限（後述の「ポリシーの大きさの上限」）。超過は、パースやコンパイルの前に error として報告する

`permissions` の valid な key-value は `tools/gen-permissions` で GitHub REST API OpenAPI spec（`components/schemas/app-permissions`）から生成し、`internal/webhook/permissions_gen.go` に保存する。毎週月曜に `.github/workflows/update-permissions.yml` が自動更新する。

Check Run 名: `ghmint / policy validation`

**PR のポリシーは評価しない**: PR head の Rego は信頼できない入力であり（fork からの PR でも webhook は届く）、評価にはメモリ上限が無く数百バイトの Rego で数 GiB を確保できる。そのため webhook ではパースとコンパイルのみ行い、`permissions`・`app` の値は AST から定数として読む（`ast.JSON`）。`input` や他ルールの参照・関数呼び出し・内包表記・部分ルールは「定数でない」として warning にとどめる（ランタイムの評価が正）。

- ポリシーファイルは `regocaps.MaxPolicyBytes`（64 KiB）まで。超過は check run の failure。`pkg/policystore/github` も同じ上限で拒否する
- パースとコンパイルにも上限が要る（後述の「ポリシーの大きさの上限」）。構文エラーの報告は 1 ファイル 10 件まで

**設定**:
- `STS_WEBHOOK_SECRET` 環境変数が未設定の場合、`/webhook` ルートは登録されない

## 複数の GitHub App

`STS_APP_ID` + `STS_KMS_*` は `default` という名前の App として扱う（後方互換）。追加の App は `STS_APPS=name1,name2` で名前を列挙し、名前ごとに `STS_APP_<NAME>_ID` と `STS_APP_<NAME>_KMS_{PROJECT_ID,LOCATION,KEYRING_ID,KEY_ID,KEY_VERSION}` を設定する（`<NAME>` は大文字化・`-` → `_`）。名前は `[a-z][a-z0-9-]{0,31}`、`default` は予約語。envconfig は `envconfig:"NAME"` タグがあると prefix 無しのキーにフォールバックするため、`Config` ではタグを使わず `split_words` で名前を導く（例外は Cloud Run が設定する `PORT`）。追加 App の変数は `os.LookupEnv` で読む（`internal/config`）。

- `main.go` が App ごとに KMS Signer と `installation.Client` を作る（キャッシュは App ごとに独立）
- `default` の Client が policystore・webhook に使われ、`pkg/app` の `Config.Installation` になる。他は `Config.Apps`（`map[string]*installation.Client`、`default` は予約）
- トークン発行は `Verifier` が返した `Result.App` の Client で行う。未登録なら `server.issue` が `issueDenied` にする（クライアントには理由を出さない）
- webhook は `default` の App だけで受け、`app` ルールが登録済みの名前かも検証する（定数で書かれていない場合は warning）
- `POST /token` のリクエスト/レスポンス形式は変えない

## Verifier インターフェース

```go
type Verifier interface {
    Verify(ctx context.Context, claims map[string]any, scope, policy string) (verifier.Result, error)
}

type Result struct {
    Permissions  map[string]string
    Repositories []string
    App          string // 省略時は verifier.DefaultApp ("default")
}
```

- `claims`: OIDC 検証済みの ID Token 全クレーム（`internal/oidc.Claims.Raw`）
- `scope`: `<org>` または `<org>/<repo>` 形式
- `policy`: ポリシー名（例: `"test-policy"`）

`ok bool` は持たない。発行不可の場合は `*verifier.DenialError` を `err` として返す。内部エラー（ネットワーク障害・OPA 実行エラー等）は通常の `error` で返す。呼び出し側は `errors.As(err, &denialErr)` で区別する。

## Signer インターフェース

```go
type Signer interface {
    SignRS256(ctx context.Context, data []byte) ([]byte, error)
}
```

`ctx` は KMS API 呼び出しなどの非同期処理でキャンセルを伝播させるために必須。`internal/signer` の RSA 実装は `ctx` を無視してよい（ローカル処理のため）。

`pkg/signer/kms` の実装は `Close()` メソッドを持ち、gRPC クライアントを解放する。`Close()` 後の `SignRS256` 呼び出しは `ErrSignerClosed` を返す。

## PolicyStore インターフェース

```go
type PolicyStore interface {
    Fetch(ctx context.Context, scope string, policy string) ([]byte, error)
}
```

## Rego ポリシーの契約

パッケージ名は `ghmint`。`input` には ID Token の全クレームが渡される（`sub`, `repository`, `ref`, `workflow` 等）。

### フレームワークが評価するルール

| ルール | 必須 | 説明 |
|---|---|---|
| `data.ghmint.issuer` | **必須** | 許可する OIDC Issuer。フレームワークが `input.iss` と照合する。未定義なら deny。 |
| `data.ghmint.permissions` | **必須** | 発行する Installation Token に付与する権限。未定義ならエラー。 |
| `data.ghmint.allow` | **必須** | 発行可否。`true` でなければ deny。`false` と undefined は区別してログに記録する（前者はポリシーが明示的に拒否、後者はポリシーの設定ミス）。 |
| `data.ghmint.repositories` | 省略可 | アクセスを許可するリポジトリ一覧。省略時はデフォルト動作（後述）。 |
| `data.ghmint.app` | 省略可 | トークンを発行する GitHub App の名前（文字列）。省略時は `default`。未登録の名前・文字列以外・空文字は deny（fail-closed、403）。 |

### issuer について

1つのポリシーファイルで許可できる issuer は1つ。複数の OIDC プロバイダーを許可したい場合はポリシーを分ける。

### repositories の挙動

| ポリシーの定義 | 挙動 |
|---|---|
| 未定義（undefined） | ポリシーファイルの置き場所リポジトリのみ（scope に対応するリポジトリ） |
| 無条件の定数 `repositories := []` が 1 つだけ | GitHub App がアクセス可能な全リポジトリ（制限なし） |
| 評価結果が空配列（上記以外） | deny。条件・`default`・`else`・内包表記などで空になった場合は「該当なし」とみなす |
| `["org/a", "org/b"]` | 指定したリポジトリのみ |

全リポジトリの判定は、評価結果ではなくソース（AST）で行う（`regocaps.GrantsAllRepositories`。PR チェックと共通）。評価結果だけでは、書かれた `[]` と、絞り込んだ結果の空配列を区別できない。

`permissions` が空のトークン要求は、GitHub では「App の全権限」を意味する。Rego 版の `Verifier` は空を deny するが、自作の `Verifier` に備えて `server.issue`（deny）と `installation.IssueToken`（エラー）でも拒否する。

**`scope=<org>/<repo>` の場合**: `repositories` がポリシー内で定義されていたらエラー。必ず undefined にして、単一リポジトリ（scope のリポジトリ）のみに絞られる動作を使う。

**`scope=<org>` + undefined の場合**: デフォルトは `<org>/.github` になる。これは仕様上の一貫性として受け入れているトレードオフ。org スコープで複数リポジトリにアクセスしたい場合は `repositories` を明示する。

### ポリシーの大きさの上限

OPA のパースとコンパイルは、ファイルの大きさに比例しない時間とメモリを使い、途中でキャンセルもできない（`rego.Eval` の context はコンパイルに効かない）。上限なしでは、252 バイトのファイル（内包表記を 16 段入れ子にしたもの）のコンパイルに約 10 秒、64 KiB のファイル 1 つのパースに最大 7 GiB かかる。そのため、PR チェックと `/token` の両方が `regocaps.ParseModule` を通してポリシーを読む。上限を超えたポリシーは、PR チェックでは error、`/token` では deny（fail-closed）になる。

| 上限 | 値 | 理由 |
|---|---|---|
| ファイルサイズ | 64 KiB（`MaxPolicyBytes`） | — |
| 1 行の長さ | 4,096 バイト（`MaxLineBytes`） | パーサはエラー 1 件ごとにその行の写しを持つので、メモリが行の長さの 2 乗で増える |
| 文字 | UTF-8 のテキスト（NUL を含まない） | 同上（不正なバイト 1 つごとにエラーが 1 件出る） |
| 式の入れ子 | パーサの再帰上限 1,000（配列で約 500 段、関数呼び出しで約 100 段） | OPA の既定（100,000）では、開き括弧だけのファイルで 100 MiB を超える |
| 項と式の数 | 2,000（`MaxNodes`） | コンパイルの一部は rule body の大きさの 2 乗の時間がかかる |
| 内包表記・`every` の入れ子 | 4 段（`MaxComprehensionDepth`） | 型チェックが 1 段ごとに約 2.6 倍になる |

この上限内では、最悪の入力でもパースは約 6 ms、コンパイルは約 80 ms で終わる（実測）。上限の値を変えるときは、同じ計測をやり直すこと。OPA を更新したときも、パーサとコンパイラの挙動が変わりうる（`internal/regocaps/limits_test.go` が、既知の悪性入力が弾かれることを確かめる）。

サーバーログには、パーサのエラーをそのまま出さない（`Error()` は全エラーの行を出力する）。`regocaps.ErrorSummary` で 1 件目と件数だけにする。

### ポリシー例

```rego
package ghmint

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "read"}

allow if {
    input.repository_id == "123456789" # yagihash/app
    input.ref == "refs/heads/main"
}
```

リポジトリや owner は、名前ではなく ID（`repository_id` / `repository_owner_id`、文字列）で照合する。名前は改名や削除のあとに第三者が取得できる。

ポリシーが要求できる権限に制限はない。App に organization 権限を与えると、App がインストールされたどのリポジトリのポリシーからでも要求できる（意図した仕様。README に注意を書いている）。

## デプロイモデル（リファレンス実装）

- **実行環境**: Google Cloud Run
- **ロギング**: Cloud Logging
- **秘密鍵管理**: Google Cloud KMS（開発時も同じ。`internal/signer` の RSA ファイル signer を選ぶ設定は無い）
- **コンテナ**: `gcr.io/distroless/static-debian12:nonroot`
