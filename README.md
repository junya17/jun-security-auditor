# jun-security-auditor v0.1.0

AIで開発したWebアプリを自分で診断するための、防御側の研究プロトタイプ。
Python 3.11+ / FastAPI / pytest。攻撃・クローリング・認証情報の送信は行わない。
**所有者自身または明示的に許可された対象専用。診断結果は安全性の保証ではない。**

## 何を検査するか

| 項目 | 実装 | 診断の限界 |
|---|---|---|
| HTTPS | HTTPの指摘、実際のHTTPS接続確認 | HTTP→HTTPSリダイレクト先を追跡しない |
| TLS | OSの信頼ストア、証明書チェーン、ホスト名、TLS 1.2以上、期限30日警告 | 接続1回の結果。全暗号スイート・失効・TLS構成の網羅検査ではない |
| CSP | enforcingヘッダー、script-src系の簡易ルール | nonce/hash、複数ポリシー、ブラウザ挙動などの完全解析やXSS証明は未実装 |
| Cookie | Set-CookieごとにSecure、HttpOnly、SameSiteを確認 | HEAD応答だけ。セッション属性の用途やJavaScript利用は判断しない |
| HTTPヘッダー | HSTS、nosniff、Referrer-Policy、Permissions-Policyの有無・基本形、フレーム制御の手掛かり | 実効設定の完全な解析は行わない |
| CORS | 通常HEAD応答に含まれるヘッダーの観察 | Origin反射、OPTIONS、資格情報付きリクエストなどの能動テストはしない |
| Secrets | 限定したテキストファイルから秘密鍵形式、APIキー等の候補を抽出 | 正規表現。誤検出・見逃しあり。Git履歴・バイナリ・難読化・全ファイルは未検査 |
| Dependencies | pip-audit JSONを取り込み、既知の脆弱性ID・修正版を表示。CLIで実環境レポート取得も可 | PyPI系Pythonパッケージのみ。情報鮮度・対象環境との一致は利用者が確認 |

**診断は匿名HEAD 1回。** 2xx以外の応答はヘッダー診断未検証とする。
秘密情報の中身、Cookieの値、認証ヘッダー、HTTP本文は結果に出さない。
検査元のネットワークからの観測に限る。

## インストール（macOS / Linux）

ZIPを展開し、ターミナルで実行。

```bash
cd jun-security-auditor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,deps]'
python -m pytest -q
```

初回依存インストールにはネット接続が必要。CIはPython 3.11/3.12を対象とする。
TLS統合テストは openssl コマンドを使用する。

## まずは自分のPC上のデモで

ターミナル1（サンプルの無害なディレクトリだけを公開）:

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory examples/demo-source
```

ターミナル2:

```bash
jun-audit scan --scope examples/scope.example.json my-local-app
jun-audit scan --scope examples/scope.example.json my-local-app --json
```

HTTPサーバーは動作確認用であり、本番向けではない。例のdependency-demo.jsonは
**架空データ**。診断エンジン自体はインポートされた証拠が架空か真正か判断しない。
このデモのdependency結果は実際の安全性を示さない。
終了時はターミナル1で Ctrl+C。

## 自分のアプリを登録

管理者がローカルのscope.local.jsonに許可済み対象を登録する。
以下は例。example.invalidを自分が管理するHTTPS URLへ置き換える。
パスは設定ファイルからの相対パスまたは絶対パス。

```json
{
  "targets": {
    "my-app": {
      "authorized": true,
      "url": "https://example.invalid/",
      "source": "../my-app",
      "dependency_report": "my-app-audit.json"
    }
  }
}
```

URL、source、dependency_reportはそれぞれ任意（少なくとも1つ必要）。
ローカル実験用に loopback: true を明示すると、ループバックアドレスだけを許可する。
通常は公開ユニキャストIPのみを許可し、プライベート、リンクローカル、マルチキャスト等は拒否。
DNS応答を全件検査し、許可済みIPに直接接続する。プロキシ・リダイレクト・URL資格情報・
クエリ・フラグメントは使わない。TLS SNIとホスト名検証は元のホストを維持する。
authorizedは管理者による許可の宣言であり、所有権を自動確認する仕組みではない。

```bash
jun-audit scan --scope scope.local.json my-app --json
```

終了コード: 0 = 検査済み項目で警告・危険・未検証なし、1 = 危険、2 = 警告または未検証、
3 = 実行/設定エラー。CLI引数不正はargparseの2。

## FastAPI（ローカル専用）

```bash
export JUN_AUDIT_SCOPE="$PWD/scope.local.json"
export JUN_AUDIT_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m uvicorn jun_security_auditor.api:app_factory --factory --host 127.0.0.1 --port 8767
```

別のターミナルで同じトークンを安全に設定してから実行。
トークンをGit、ログ、スクリーンショットに保存しない（Swagger UIには必要時のみ入力）。

```bash
curl http://127.0.0.1:8767/health
curl -H "Authorization: Bearer $JUN_AUDIT_TOKEN" http://127.0.0.1:8767/v1/targets
curl -X POST -H "Authorization: Bearer $JUN_AUDIT_TOKEN" http://127.0.0.1:8767/v1/audit/my-app
```

Swagger UI: http://127.0.0.1:8767/docs

| API | 認証 | 目的 |
|---|---|---|
| GET /health | 不要 | 起動と設定の確認 |
| GET /v1/targets | Bearer | 登録済みID |
| POST /v1/audit/{target_id} | Bearer | 許可された1件を検査 |

APIでは任意URL/ファイルパスを受け付けない。リクエスト本文を対象指定に使用しない。
トークンなし(401)、未知ID(404)、未設定(503)、同一プロセスで同時診断中(429)を拒否。
Host制限あり、CORSを有効にしていない。単一ワーカー、ループバック起動専用。
APIをインターネットやLANに公開しない。管理者のみ設定ファイルを編集できるようにする。

## 依存ライブラリの実データの取得

対象アプリの仮想環境で pip-audit をインストールし、実際の環境の最新のレポートを取得する。

```bash
python -m pip install pip-audit
python -m pip_audit --local --format json --output my-app-audit.json
```

脆弱性が見つかると終了コード1になる場合がある。コマンド出力を確認する。
または、jun-audit自身を対象環境に導入した場合のみ、その現在のPython環境を以下で診断可能。

```bash
jun-audit dependency-audit --allow-network --output my-app-audit.json
```

このコマンドはネットワーク利用を明示的に許可した場合だけ起動し、パッケージ名・バージョンを
脆弱性情報サービスに送信しうる。既存出力を上書きしない。外部サービスの失敗時は成功扱いにしない。
結果のJSONパスをscopeのdependency_reportに指定すればCLI/API両方で同じ評価ができる。
APIから外部問い合わせやpip実行は行わない。今回のテストは架空JSONを使用し、
実際の外部脆弱性データベースへの問い合わせは実行していない。

## 結果の読み方

- pass: 対象となる基本的なチェック条件を満たした。
- warning: 設定を確認すべき点、または秘密情報の候補。
- danger: 平文通信、TLS検証失敗、既知脆弱性等の強い注意信号。
- unverified: 情報不足、機能対象外、失敗等。

一つのpassは対象全体の安全性を意味しない。弱いヘッダーは脆弱性の存在証明ではない。
出力JSONにはschema_version、target、observed_at（UTC）、summary、findings、limitationsがある。

## 設計

```text
  CLI                    API (Bearer token + local scope)
   |                              |
   +---- authorized Target -------+
                   |
                engine
            /      |      \
       web.py   local.py   local.py
        HEAD     secrets   pip-audit JSON
            \      |      /
               report JSON
```

scope.py: 許可リスト、URL・IP検証。web.py: TCP/TLS/HTTP観測、基本ルール。
local.py: 読み取り専用ソーススキャン、依存監査結果の解釈。
engine.py: CLI/API共通。model.py: 所見と結果スキーマ。

ソーススキャンは対象拡張子、最大500候補/ディレクトリ、1ファイル512KiB、候補100件。
.git、node_modules、ビルドディレクトリ、仮想環境等を除外。シンボリックリンクを辿らない
（信頼されたローカルディレクトリを前提とし、並行変更によるディレクトリTOCTOU対策は未完成）。
秘密候補の位置のみ表示。ファイル名自体に秘密情報を含めないこと。
ネットワークのソケットタイムアウトは5秒/操作。DNSや低速応答の総実行時間保証は未実装。
強制終了・分散レート制限・監査ログ・認証済み診断・ブラウザ診断・JS依存診断・AI解析は未実装。

## 既存GitHubプロジェクトとの関係（2026-12-28）

接続済みGitHubで junya17 の同名リポジトリを照会、"auditor" 名称検索を行った。
同名は404、名称検索は0件だった。可視範囲・READMEベース確認であり、
非公開やアクセスできないリポジトリ・全コードの重複までは否定できない。

- [jun-auth-lab](https://github.com/junya17/jun-auth-lab): 認証・Cookie・CSP・CORS等の学習ラボ。共通テーマはあるが本ツールは外部仕様の受動診断向け。
- [jun-security-box](https://github.com/junya17/jun-security-box): ARP異常・信頼設定・LAN監視。役割が異なる。
- [jun-wifi-lab](https://github.com/junya17/jun-wifi-lab): Wi-Fi計測・ネットワーク品質。
- [mini-edr-macos](https://github.com/junya17/mini-edr-macos): macOSプロセス監視。
- jun-memory-lab: OSメモリ研究（名称を確認。 README全体は未調査）。

v0.1.0のソースコードを本リポジトリで公開。GitHub上のCI結果はActionsで確認してください。

## テスト

```bash
python -m pytest -q
```

ローカルHTTPサーバーでHEADとリダイレクト拒否、自己署名の実験証明書を用いた
信頼済み/未信頼TLSの実接続テストを行う。
URL・DNSの拒否条件、CSP/Cookie/CORS、秘密のマスキング、
依存JSONの解析、API認証/許可リスト/Host制限を検証する。
外部Webサイトに対するテストは実施しない。
