# jun-security-auditor v1.0.0

AIで開発したWebアプリを自分で診断するための、防御側の研究プロトタイプ。
Python 3.11+ / FastAPI / pytest。攻撃・クローリング・認証情報の送信は行わない。
**所有者自身または明示的に許可された対象専用。診断結果は安全性の保証ではない。**


## v1.0.0: ローカルAIによる解説・修正提案（Ollama）

診断エンジンの判定と独立した、任意の日本語学習・修正ガイダンス。SASTの8ルールと、依存アドバイザリ一致（pip-audit/OSV）、KEV一致の3種類（合計11種類）が対象。現時点では **一般的なルールの解説** であり、個別コードの精査、特定パッケージ/CVEの根本原因・修正版の断定、自動修正・実行、実際の悪用可能性評価は行わない。その他の診断項目にも従来の修正ガイダンスを残す。

### macOSで有効にする

1. [Ollama公式ダウンロード](https://ollama.com/download) から導入する。既にOllamaが動作している場合は先に終了し、次のコマンドでローカル専用サーバーを起動する（既存の設定を変更する場合は内容を確認する）。

```bash
OLLAMA_NO_CLOUD=1 OLLAMA_HOST=127.0.0.1:11434 ollama serve
```

Ollamaのログでクラウド機能が無効になったことを確認する。設定方法: [Ollama FAQ](https://docs.ollama.com/faq)。公開ネットワークにバインドしない。Ollamaの通信やモデルの真正性は本ツールから独立に検証しない。

2. 別のターミナルでローカルモデルを取得する（初回ダウンロードにはネット接続・数GBの空き容量が必要）。

```bash
ollama pull qwen2.5-coder:7b
```

メモリが不足する場合は `qwen2.5-coder:3b` も選べる。モデルのライセンスや容量は [Ollamaモデルページ](https://ollama.com/library/qwen2.5-coder) を参照。モデルはアプリに同梱しない。

3. リポジトリ内の仮想環境でインストールして、ダッシュボードを起動する。

```bash
source .venv/bin/activate
python -m pip install -e .
jun-audit dashboard --root ~/Desktop --history ~/.config/jun-security-auditor/history --ai-model qwen2.5-coder:7b
```

`--ai-model` を省略するとAI機能は無効（既存動作のまま）。ブラウザで `http://127.0.0.1:8767/dashboard` を開き、ターミナルのセッショントークンで接続。許可対象をSASTまたは通常/オンライン依存検査で診断し、対応するWARNING/DANGERの「AI解説・修正提案」を選択して毎回の確認に同意する。Ollamaモデルが未起動・未取得の場合は失敗を表示し、診断結果は維持する。

### セキュリティと検証

- 同一Origin・Bearer認証・明示的利用許可・許可対象/パス/スコープ再検証・相互排他を維持。直近の1診断から対象と対応ルールIDの集合だけをメモリ保持し、レスポンス本文やファイル位置は保持しない。
- 送信先は固定 `127.0.0.1:11434/api/chat`（[Ollama Chat API](https://docs.ollama.com/api/chat)）。モデルは2つの固定名のみ。プロキシ・リダイレクト・ツール呼び出し・任意プロンプト・任意URLは使わない。送るのはアプリに内蔵された一般ルール説明のみ。対象名、ファイル名、ソース、URL、パッケージ名、個別CVE、秘密情報、トークンは送信しない。
- 生成850トークン・コンテキスト4096・応答128KiB/表示12000文字の上限、ソケット無通信タイムアウト120秒（総時間上限ではない）。各回答後にモデルのアンロードを要求する。失敗時に外部AIへフォールバックしない。
- 回答はテキスト表示のみ。日本語の固定ガイドはAI生成ではなく、生成回答とは区別して表示する。日本語の指示を行うが言語混在を完全には防げない。内容を実行・HTML解釈・パッチ適用・判定変更・履歴/JSON/PDF保存しない。回答の正しさ、日本語品質、修正の安全性は保証しない。診断結果の再検査と人間のレビューが必要。
- AI機能のオフラインテスト12件成功（HTTP通信とAI応答を模擬）。既存ダッシュボード9件成功。JS構文・Pythonコンパイル成功。所有者のMacで qwen2.5-coder:3b を使用したCWE-79候補の解説出力を確認。初回は英語・中国語が混在したため、日本語プロンプトを強化し、11種類の日本語固定ガイドをAI回答と分離した。改善後、所有者提供の出力で原因・危険性・安全な修正例・再検査方法の4項目が日本語で生成されたことを確認した。ただし、文字表示のみの場合は textContent を優先するなど、修正案は人による確認が必要。実機確認はこの1ルール・3Bモデルの例に限る。全ルール、他モデル、応答速度、クラウド無効化設定、実際の修正効果、PDF・全画面の動作は独立に再検証していない。CIは実モデルをダウンロード・起動しない。AI出力は一般的な助言であり、脆弱性確定や安全性の保証ではない。GitHub Actionsの結果はPRを参照。


## 実機検証事例 / Real-world validation (2026-12-30)

**ローカルPythonアプリの依存関係を監査し、更新・再検査でOSV一致件数を23件から0件へ低減。**

macOS上の所有者の住宅資材データ閲覧アプリを、Webダッシュボードから検査した事例。
以下は所有者が提供した実機画面の記録に基づく（生のOSV応答やJSONレポートの独立検証は未実施）。

1. 固定依存ファイルから2パッケージを検出して照会。
2. 仮想環境のメタデータ自動検出で、依存ファイルに未記載の `pip` と `setuptools` を含む4パッケージを発見。
3. OSV照会で23件のアドバイザリID一致を報告。集計カードは個別一致23件＋要約1件でDANGER 24。
4. 所有者が対象の仮想環境内で `pip` と `setuptools` を更新。
5. 再検査で4/4件の照会完了、OSV一致0件、DANGER 0、未検証0を画面上で確認。

| パッケージ | 更新前 | 更新後 | OSV一致（前 → 後） |
|---|---|---|---:|
| et-xmlfile | 2.0.0 | 2.0.0 | 0 → 0 |
| openpyxl | 3.1.5 | 3.1.5 | 0 → 0 |
| pip | 23.2.1 | 26.3.1 | 14 → 0 |
| setuptools | 65.5.0 | 84.2.1 | 9 → 0 |
| **合計** | | | **23 → 0** |

**技術的成果:** 実環境のパッケージ資産の把握、既知脆弱性との照合、修正、再検査という脆弱性管理サイクルを実践。仮想環境の自動検出とブラウザの一覧表示も確認した。

**検証の限界:** 一致件数はパッケージとアドバイザリIDの組であり、重複のないCVE件数ではない。CVSS、実際の悪用可能性、KEV、アプリ全体の安全性、更新後の機能回帰はこの事例では評価していない。時点依存の観測結果であり、自動ブラウザE2Eや独立した再現試験ではない。

**English:** In an owner-operated macOS test, automatic virtual-environment inventory discovered four Python distributions, including two previously omitted by the requirements file. OSV returned 23 package–advisory ID matches before remediation and zero after upgrading pip and setuptools. This demonstrates a practical inventory–detect–remediate–rescan workflow; it does not establish that the application is vulnerability-free.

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
| Dependencies | pip-audit JSON・CVE別名・修正版、固定バージョン一覧、任意のOSVオンライン照会と仮想環境検出 | 通常診断は取得済み証拠に依存。OSVは完全固定バージョンのID一致のみ（詳細は後述） |
| SBOM | CycloneDX 1.6 JSON、PURL、重複排除、情報源・限界を記録 | 部品一覧のみ、完全な依存関係グラフやライセンス検査は未実装 |
| CISA KEV | ローカル公式カタログとのCVE・別名照合、悪用確認済み候補をdangerに分類 | カタログの真正性・鮮度、レポートの対象環境との一致は利用者が確認 |
| Permissions | world-writable、setuid/setgid、秘密候補ファイルのモード、DockerfileのUSER、GitHub Actions token permissions | 静的ヒューリスティック。実行時権限・ACL・組織設定は未検査 |

**URL診断は匿名HEAD 1回。** 2xx以外の応答はヘッダー診断未検証とする。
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
任意の kev_catalog にローカルKEV JSONを指定できる。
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


## v0.6.0: ソースコードの静的解析（SAST）

対象アプリを実行せず、許可済みローカルソースからセキュリティ上の注意パターンを検出する。従来の通常診断・オンライン依存検査・SBOM・CVSS/KEV・定期監視は変更しない。SASTは独立したオフライン診断モードであり、ブラウザの「静的解析（SAST）」ボタンまたはCLIから明示的に実行する。

```bash
jun-audit dashboard --root ~/Desktop --history ~/.config/jun-security-auditor/history
# または、許可済み対象を設定した上でCLIから実行
jun-audit sast --scope ~/.config/jun-security-auditor/scope.json kenseki --json
```

検出の場所（相対ファイル名と1始まりの行番号）、ルールID、関連CWE、確認・修正方法を表示する。候補はすべてWARNING（脆弱性確定・悪用可能性・CVSSではない）。PASSは選択ルールの範囲内でのカバレッジ状態、未検証は読み込み・構文解析・対象形式・上限などの制約。JSON/PDF印刷対応。履歴を有効にした場合はSAST専用の集計履歴として前回と比較し、コード位置や内容は履歴に保存しない。個別のSAST候補の増減追跡は未実装。

| ルール | CWE（関連分類） | 検出パターン |
|---|---|---|
| sql-dynamic | 89 | Python execute/executemany/executescript に渡す直接的な文字列構築、同じ字句スコープの単一先行代入 |
| shell-command | 78 | Python os.system/os.popen、subprocessのshell=Trueまたは非定数のshell指定 |
| dynamic-code | 95 | Python eval/exec、JS eval/Functionの呼び出し |
| deserialization | 502 | Python pickle/dill/marshalの読込、明示SafeLoader以外のyaml.load系など |
| tls-verification | 295 | requests/httpxのverify=False、未検証SSLコンテキスト |
| archive-extraction | 22 | 明示的な `filter="data"` 以外のextractall呼び出し（未指定、None、fully_trusted、動的/カスタムフィルタ、ZIP等も確認候補になる） |
| dom-html | 79 | JS innerHTML/outerHTMLへの動的代入、insertAdjacentHTML、document.write/writeln |
| weak-hash | 328 | hashlibのMD5/SHA-1コンストラクタ（非セキュリティ用途も要確認） |

**SAST精度改善:** アーカイブではフィルタ指定の有無だけで安全と判断せず、明示的な文字列 `filter="data"` 以外を確認候補とする。カスタムフィルタの安全性、Pythonのバージョン、メンバーのリンク・展開先などは別途確認が必要。JSではセミコロンなしの固定文字列の代入に続く別行の識別子による誤検出を抑制する。演算子・メソッド呼び出しなどで続く式は引き続き候補とする。どちらも限定的な構文パターンであり、脆弱性確定や安全性保証ではない。

対応: UTF-8 PythonのAST、JS/mjs/cjsの限定的字句解析、HTML内のインラインclassic/module script。Pythonの単純なimport別名と単一先行代入を参照するが、真の名前解決・データフロー・テイント解析・検証関数・分岐・実行時の攻撃可能性は解析しない。SQLの変数経由・複雑なORM、パラメータの出所、JSの正規表現/テンプレート/計算プロパティ/フレームワークなどは誤検出・見逃しがある。テンプレート内の式は解析しないため未検証を併記する。TypeScript/JSX/Vue/Svelte、外部script、HTMLイベント属性などは対象外。一般的な入力検証漏れを網羅的に証明するものではない。

安全性: 外部ネットワーク通信・対象コードのimport/実行・インストール・自動修正なし。ダッシュボードAPIはBearer認証・Host/同一Origin・対象ID・許可パス・設定変更確認と既存の排他制御を維持する。読み取り専用APIモードでは無効。POSIX記述子相対のディレクトリ探索とO_NOFOLLOW/通常ファイル確認でシンボリックリンク・複数ハードリンクを拒否。上限は300ファイル/300ディレクトリ/10000項目/深さ24/ファイル256KiB/総読込8MiB/ファイル解析ノードまたは字句30000/候補200。node_modules・仮想環境・.git等を除外。信頼されたローカルファイルシステム前提で、同一ユーザーによる並行変更・全ハードニング・完全なメモリ/時間制限を保証しない。コード本文や文字列リテラル、認証情報を出力しない（相対ファイル名自体は機密になりうる）。CIではSASTを独立ジョブとして自動実行する。候補・未検証はREVIEWとして手動確認し、既存の通常診断のCIゲートは変更しない。

### 試験用ソース

`examples/sast-demo` を許可対象に登録し、「静的解析（SAST）」を実行する。意図的に危険な構文を含む**解析専用**のサンプルであり、関数を実行・import・配信したり本番アプリに流用したりしない。実際の攻撃や外部アクセスは不要。

ローカル試験では2ファイルからWARNING 4候補（SQL構築・シェル呼び出し・動的評価・DOM HTML書込み）、カバレッジPASS 1を確認。パラメータ化SQLとtextContentの対照例はこのルールでは検出されない。追加unittest 12件成功、ローカルで実行可能なunittest 82件中81成功・CVSS依存なしで1skip。pytest依存の既存モジュールはローカル未実行。JS構文チェック・Pythonコンパイル成功。GitHub Actionsで全pytestを実行する。所有者のMac上のダッシュボードで実際のローカルアプリを検査し、2ファイル（Python 1 / HTML 1）・WARNING 7・未検証 1・PASS/DANGER 0と、CWE-79候補のファイル位置表示をスクリーンショットで確認した。ソース本文を独立に確認しておらず、脆弱性の有無、検出精度、Mac上のデモ再現、PDFレイアウトは未検証。


## v0.5.0: 診断履歴・差分・定期監視・PDF保存

### 履歴を有効にする（任意）

従来の起動コマンドも引き続き使用できる。履歴を保存する場合だけ、所有者専用のディレクトリを指定する。

```bash
jun-audit dashboard --root ~/Desktop --history ~/.config/jun-security-auditor/history
```

通常診断・オンライン依存検査の完了時に、日時、判定件数、オンライン検査の完全固定パッケージ識別子・照会状態・一致IDをSQLiteに保存する。ダッシュボードの「診断履歴・新規一致通知」から最新30件を確認できる。対象の設定・許可root・scopeファイル・診断方式が同一の場合だけ前回と比較する。既存の許可リスト、Bearer認証、Host/Origin制限、オンライン検査ごとの明示的な通信同意を維持する。読み取り専用APIでは履歴無効。

- 初回は基準記録。以後はPASS/WARNING/DANGER/未検証の所見件数の差分と、オンライン検査ではパッケージの種類・名前・版・アドバイザリIDの完全一致単位の増減を表示する。別名統合後のグループ数とは別指標。
- 新規一致は前回と比較して新たに観測されたIDであり、新規公表や実際の悪用を意味しない。前回の照会範囲が不完全なら「不明」に分類する。同一版が完全照会されていない場合、以前の一致を修正済みとは判断しない。版の増減も観測情報に限定する。
- 最大200履歴を全対象・全モードで共有、古いものから自動削除。1記録1 MiB、最大200部品・1000一致ID、差分一覧は各50件まで（件数は別表示）。保存は原子的なSQLiteトランザクション。保存失敗時は診断結果を維持し、失敗を画面に通知。
- 所見の本文、ソースコード、ファイルパス、URL、認証情報、脆弱性の長文説明、CVSS/KEV詳細は保存しない。対象の設定から導くハッシュと必要最小限のメタデータのみ。SQLiteは**暗号化されない**。所有者のみアクセスできるディレクトリ/DB（通常0700/0600）を要求し、シンボリックリンク・非通常ファイル・複数ハードリンクを拒否する。同一OSユーザーによる改変への耐性や削除データの安全消去は保証しない。リポジトリ外に置き、バックアップ・共有にも注意する。
- 保存した履歴は完全な過去レポートの再表示ではない。完全なレポートが必要なら診断時にJSON保存する。

### 定期監視（明示同意・前景プロセス）

対象名を登録してから別のターミナルで実行する。例では60分ごと（診断完了後の待機時間）にオンライン依存検査を繰り返す。

```bash
jun-audit monitor --root ~/Desktop --history ~/.config/jun-security-auditor/history --allow-network --interval-minutes 60 kenseki
```

`--allow-network` は監視停止までOSVへのパッケージの種類・名前・版の反復送信を許可する（非公開パッケージ名を含みうる）。各回の開始前にscopeと許可パスを再読込し、対象設定の変更・削除で停止。診断結果と新規一致のALERTをターミナルに出すほか、同じ履歴ストアを使うダッシュボードを更新して確認できる。監視のオンライン検査には詳細OSV照会やKEV照合を使わないため、詳細に基づく優先度の変動は比較しない。最低15分、最大7日。Ctrl+Cで停止。1回だけ実行する `--once` は外部スケジューラから利用可能（終了コード0/1/2/3）。起動時に自動常駐する仕組み、メール・OS通知、クラウド通知は未実装。Macのスリープやプロセス終了中に診断しない。ダッシュボードとの同時監視では保存完了順で比較するため、重複実行は避ける。

### PDFレポート

現在表示中の診断結果で「PDF保存 / 印刷」を押し、OSの印刷ダイアログからPDF保存を選択する。印刷用CSSで入力操作・履歴一覧を除外し、全判定・ライブラリ・詳細・優先順位・限界を印刷対象にする。外部サービスやPDFライブラリ不要。PDFはブラウザの印刷機能を使い、サーバーで生成するPDFファイルではない。保存前にファイルパスやパッケージ名などの機密を確認する。

### 検証状況

履歴・差分・定期監視・認証・範囲変更/通信失敗時の扱いについて追加unittest 10件成功。ローカルで実行可能なunittestは70件中69成功・CVSS実ライブラリなしで1skip。pytest未導入によりpytest依存の既存モジュールはローカルで未実行。JS構文チェック・Pythonコンパイル成功。GitHub Actionsのpush/PRでTests・Security auditがすべて成功。PRのPython 3.11/3.12各102テスト成功（各1警告）。実機検証の範囲は以下を参照。履歴の暗号化、通知配信・常駐サービス、過去の完全レポート再構築は未実装。SASTはv0.6.0を参照。

### 実機検証 / Owner-operated macOS validation (2026-12-30)

所有者提供のダッシュボード画面とターミナル出力に基づく手動確認（独立再現・生のSQLite/OSV応答の検証ではない）。

| 項目 | 観測された結果 |
|---|---|
| 通常診断履歴 | 8記録、初回基準と以後の差分0を表示。各回PASS 2 / WARNING 0 / DANGER 0 / 未検証9 |
| オンライン依存検査履歴 | 2記録、初回基準を通常診断と分離。各回DANGER 24 / 未検証1、再検査の新規一致・構成差分とも0 |
| monitor起動 | 15分間隔を指定して起動、初回診断の出力と基準保存を確認。PASS 1 / WARNING 0 / DANGER 0 / 未検証0 |

DANGERは所見件数であり、固有CVE数ではない。初回監視の `comparison_complete: false` は基準記録がないことに対応する。非一致は安全性を保証しない。通常診断とオンライン診断の結果を直接比較しない。

**English:** Owner-provided macOS screenshots show eight standard scan records and two online dependency scan records, separate per-mode baselines and an unchanged comparison. The monitor command started with a 15-minute interval and saved its initial baseline. This is evidence of the initial real-world workflow, not a verification of subsequent scheduled execution or actual new advisory alerts.

**未確認:** 第2回以降の自動実行ログ、正の新規一致通知、バージョン変化時の実機差分、実PDF生成とレイアウト、自動ブラウザE2Eは未確認。スクリーンショットや端末の生ログは公開しない。


## v0.4.0: リスク評価・優先順位

オンライン依存検査で詳細取得を有効にすると、元の一致IDとその件数を保持したまま、同一エコシステム・パッケージ名・完全固定バージョン内の明示的なOSV `aliases` の接続関係だけでグループ化する。別パッケージや単なる `related` を統合しない。詳細が未取得なら別名の照合範囲も部分的。グループ数は重複のないCVE数と同義ではない。

- CVSS 2.0/3.0/3.1/4.0について、[cvss](https://pypi.org/project/cvss/) ライブラリを使用して基本値を計算する。ベクトルを検証し環境・脅威などの追加指標を除いた基本値を表示。無効・欠落・計算不能は未評価。同一パッケージに適用されるベクトルのみを使用し、複数の値は最大値を暫定優先順位に用いる（異なるCVSS世代が混在しうる）。
- CISA KEV照合を明示的に有効にした場合だけ、公開JSONを固定のCISA公式HTTPS URLから取得し、失敗時は[CISA公式GitHubミラー](https://github.com/cisagov/kev-data)へフォールバック。認証情報・パッケージ名・ファイル位置はKEV宛てに送らない。リダイレクト禁止、各応答16 MiB以下、各接続のソケットタイムアウト5秒。カタログ件数・CVE ID・日付（0–7日）検証に失敗すれば未検証。OSV・KEVでの非一致は安全性を証明しない。
- 一致がなければKEVへの問い合わせは不要。修正優先順位（暫定的な製品内ルール）: P1=KEV一致、P2=CVSS基本値7以上、P3=4以上、P4=4未満、REVIEW=数値未評価。優先順位の実際の決定には配備環境や攻撃可能性の追加確認が必要。詳細未取得、KEV未検証・未選択、スコア不足には暫定表示を付ける。
- JSONに `risk_groups`（最大1000グループ）と `risk_summary` を追加。通常診断・ローカルKEV・CIゲートと元のOSV件数は変更しない。
- ローカル新規8テスト中7成功、既存52件成功（CVSSライブラリ未導入のため1件skip）。GitHub ActionsではPython 3.11/3.12ともにcvss 3.6を導入して各92テスト成功（1警告）、Security auditも成功。診断履歴/PDFはv0.5.0を参照。SASTはv0.6.0を参照。

### 実機検証 / Risk triage validation (2026-12-30)

所有者のmacOS上で、v0.3.0と同じメタデータ専用の試験ファイルを使用した。古いパッケージを実際にインストールする必要はない。OSV詳細取得・KEV照合を有効にしたダッシュボードの所有者提供画面から、以下を確認した。

| 項目 | 画面で確認した結果 |
|---|---:|
| 固定バージョンのOSV照会完了 | 2/2 |
| pip 23.2.1 / setuptools 65.5.0 の一致ID | 14 / 9 |
| 元の一致ID件数 | 23 |
| 明示的な別名統合後のグループ数 | 12 |
| KEV | 取得済み（カタログ日付 2026-12-29） |
| 表示例: CVE-2025-47273 / setuptools | P2、CVSS v3 8.8 / v4 8.7 |
| 表示例: CVE-2023-5752 / pip | P3、CVSS基本値 6.8 |

画面の上位表示例では既知CVEのKEV一致なしを確認した。CVSS基本値の表示、別名統合、P2/P3の優先順位、オンラインKEV取得・照合の実機動作を確認できた。

**English:** In an owner-operated macOS test using metadata only, two exact package identities were queried, producing 23 package–advisory matches and 12 alias groups. The dashboard displayed CVSS base scores, P2/P3 priorities, and a retrieved KEV catalog dated 2026-12-29.

**限界:** 画面による観測であり、生の応答やJSONの独立検証、全12グループの判定精度、実KEV一致時のP1表示、通信失敗時の実機表示、自動ブラウザE2Eは未確認。グループ数はユニークCVE数ではなく、KEV非掲載は安全性を意味しない。スクリーンショットは公開しない。

## v0.3.0: 脆弱性の詳細分析

オンライン依存検査の「脆弱性の詳細も取得」を選択して実行すると、検出済みIDについてOSVの [GET /v1/vulns/{id}](https://google.github.io/osv.dev/get-v1-vulns/) を追加照会する。詳細の送信先も固定の `api.osv.dev` のみ。任意URLや任意IDの入力、リダイレクトは許可しない。

- CVE別名・CWE分類、提供元の概要・説明（英語など原文）、深刻度ラベル・CVSSベクトルを表示する。情報不足は提供なし。原因やCVSS値を推測しない。
- 一致したパッケージのエコシステム・正規化名と一致するOSV範囲の `fixed` イベントを修正記録として表示する。現在の版に対する安全な更新先・最小修正版を確定するものではない。GitコミットIDや別パッケージの修正は含めない。
- 詳細はユニークなOSV ID最大20件、各応答512 KiB、各接続のソケットタイムアウト最大3秒、照会開始の時間予算15秒。超過・取得失敗・ID不一致・撤回済みの記録は詳細未確認として扱う。説明は有界のプレーンテキストとして描画する。
- 詳細の取得失敗でも、既存の脆弱性一致判定・件数は変更しない。JSONに `advisory_details` と `advisory_detail_summary` を追加（詳細照会を選んだ場合のみ）。
- 詳細データの出典はOSV。CVE/CWEがない場合は欠落として扱う。深刻度ラベルは提供元の宣言。v0.4.0の基本値計算・別名統合・任意KEV照合については上記を参照。実際の悪用可能性の証明、AIによる原因推定、診断履歴、PDFは未実装。
- 追加テスト7件（模擬応答・対象パッケージの修正範囲・認証と通信同意・異常応答・上限）を実施。実OSV詳細通信と新画面のmacOSブラウザ動作は、以下の所有者による手動検証で確認。独立した再現試験・自動ブラウザE2Eは未検証。

```bash
python -m unittest discover -s tests -p test_advisory.py -v
```

### 実機検証 / Advisory enrichment validation (2026-12-30)

所有者のmacOSのローカルダッシュボードで、診断専用の `requirements.txt` に過去のバージョン（`pip==23.2.1`、`setuptools==65.5.0`）を記述し、実OSV照会を実行した。脆弱なパッケージの導入・実行は行わない試験手順である。

| 項目 | 実機画面で確認した結果 |
|---|---:|
| 一致したOSV ID | 23 |
| 詳細取得 | 20 |
| 詳細未確認 | 3（最大20件の取得上限に対応） |

CVE/CWE、提供元の深刻度、CVSS 4.0ベクトル、説明、対象パッケージの修正記録が画面に表示されたことを確認。例として CVE-2025-8869 / CWE-59 / pip 25.3、CVE-2026-3219 / CWE-434 / pip 26.1 の修正記録が表示された。

English: A metadata-only fixture was used on macOS to query OSV. Of 23 matched advisory IDs, 20 details were retrieved and 3 remained unverified under the 20-ID retrieval limit. CVE/CWE, vendor severity, CVSS vectors, descriptions and fix-event records were visible in the owner-provided dashboard capture. No vulnerable software was needed for this test.

**限界:** 所有者提供の画面に基づく検証であり、生の応答・独立再現・全フィールドの網羅性は未確認。実行環境への脆弱性の適用可能性、重複のないCVE数、推奨更新先、CVSS数値や全体の安全性を確定するものではない。試験ファイル・個人情報を含むスクリーンショットは公開しない。


## ローカルWebダッシュボード

ターミナルで、プロジェクトとレポートを置いている許可ディレクトリを指定して起動する。
たとえば本リポジトリと他のプロジェクトが同じ親ディレクトリにある場合:

```bash
jun-audit dashboard --root ..
```

ブラウザで [http://127.0.0.1:8767/dashboard](http://127.0.0.1:8767/dashboard) を開き、
ターミナルに一度表示されたランダムなセッショントークンを入力する。
対象名、URLまたは許可ディレクトリからの相対ソースパスを入力し、
対象の所有権または明示的な検査許可を確認して登録する。
登録された対象を選び、診断を開始する。結果はPASS/WARNING/DANGER/未検証別に表示し、
診断JSON・CycloneDX SBOMをブラウザから保存できる。
通常の依存検査とKEV照合には取得済みJSONファイルを許可ディレクトリ内に置いて指定する。
通常診断ではダッシュボード自体はpip-auditやカタログ取得を実行しない。v0.4.0の任意オンラインKEV照合は例外。

### オンライン依存ライブラリ検査（任意）

1. 許可済み対象を選択し、**依存ライブラリをオンライン検査** を押す。
2. パッケージ名・バージョン・エコシステム（非公開パッケージ名を含む可能性あり）の外部送信を確認して許可する。
3. [OSV](https://google.github.io/osv.dev/post-v1-querybatch/) の固定HTTPS APIへ照会し、別の診断結果として表示・JSON保存する。

- 対応: ルートの単純な完全固定 `requirements.txt`、npm `package-lock.json` v2/v3、登録済みpip-audit JSON、およびソース直下のPython仮想環境（`.venv`、`venv`、`env`）。
- 仮想環境は `pyvenv.cfg` と `lib/python3.x/site-packages/*.dist-info/METADATA` の宣言情報から検出する（macOS/LinuxのPOSIX対応環境）。空の `requirements.txt` でも検出できる。対象のPython、pip、パッケージ、.pthを実行しない。
- 仮想環境ごとにシンボリックリンクを辿らず、記述子相対でフォルダを開き、メタデータのハードリンク・不正形式・直接URL/編集可能インストールを除外する。上限は500ディストリビューション、ヘッダー128 KiB、ディレクトリ項目1万、Pythonディレクトリ20。環境が複数、バージョンが不一致、グローバルパッケージが有効な可能性がある場合は未検証を併記する。従来のTOCTOU制限は残る。
- 検査結果の「ライブラリ一覧」およびJSONの `components` に、最大200個の名前・バージョン・エコシステム・検出元・照会状態・一致件数を表示する。照会失敗時は未検証、一致件数は不明。固定依存ファイルと仮想環境は重複排除して照会する。
- 仮想環境のメタデータは実際の使用・配備・パッケージの真正性を保証しない。プロジェクト外の環境、非標準レイアウト、従来型egg、直接URL、編集可能パッケージ、システム全体のパッケージは網羅しない。通常診断・SBOMの既存機能は変更しない。
- ソースコード、ファイルパス、認証トークン、URL、ロックファイル全体は送らない。プロジェクトを実行・インストールしない。
- 1回200個の重複排除したバージョン情報まで。OSV照会は15秒のソケットタイムアウト、2 MiBの応答上限、リダイレクト禁止。追加ページは取得せず未検証を表示する。
- 一致はDANGER（既知脆弱性の一致であり、CVSSや実際の悪用可能性を評価したものではない）。未固定バージョン、未対応形式、通信失敗、上限超過は未検証。PASSは照会した識別子にOSVの一致がないことのみ示す。
- 推移依存関係の解決、修正版の自動選定、実際の配備リスクの確定は対象外。CVSS基本値・別名統合・任意KEV照合はv0.4.0を参照。
- 通常診断・SBOM生成からOSVに自動送信しない。毎回の明示同意、同一Origin、Bearer認証、許可root再確認が必要。通常APIの読み取り専用モードでは無効。
- OSV応答を模擬した8件と仮想環境検出の8件の追加テストを実施。従来のオンライン検査については利用者のmacOSで2件の照会成功が画面上で報告された。仮想環境自動検出・一覧表示・実OSV連携は所有者のmacOS画面で手動確認済み（上記実機事例）。自動ブラウザE2Eおよび独立した実機再現試験は未検証。

```bash
python -m unittest discover -s tests -p test_online.py -v
python -m unittest discover -s tests -p test_venv_inventory.py -v
```

設定は既定で `~/.config/jun-security-auditor/scope.json` を作成し、登録時に保存する。
既存設定ファイルを利用するには `--scope /path/to/scope.local.json`、ポート変更には `--port 8768`。
既存のパス指定も許可ディレクトリ内に存在する必要がある。
従来の `app_factory` 起動は読み取り専用で、ダッシュボードの対象登録は無効。

安全上の設計:

- 127.0.0.1のみで待受け、プロキシヘッダーとアクセスログを無効化。
  ネットワーク公開やリバースプロキシ経由の公開をしない。
- トークンをURL、Cookie、localStorageに保存しない。ページを閉じたら再入力する。
- 既存のBearer認証、Host検査、許可対象IDのみの診断、IPアドレス検証・loopback許可を維持。
  新規登録とオンライン依存検査は同一Origin、JSON、入力サイズ上限と明示的な許可確認を要求する。
- ファイルは起動時に選んだroot内の存在する相対パスのみ登録可能。
  シンボリックリンクのroot外参照を拒否し、検査直前にも範囲を再確認する。
  同一ユーザーによる並行変更に対する完全なTOCTOU対策ではない。
- 設定への追加は既存IDの上書きを拒否し、外部変更を検知したら再起動を要求する。
  原子的に保存するが、単一プロセス・単一利用者を前提とする。複数プロセスで同じ設定を編集しない。
- フロントエンドは同梱したHTML/CSS/JSだけで動作し、外部CDNや外部画像を利用しない。
  CSP、no-store、フレーム埋込み拒否、テキストDOM描画を使用する。

追加・診断・SBOM出力に対応。ブラウザからの登録編集・削除、認証付き検査、複数利用者、
実行中のキャンセル、自動ブラウザE2E検証は未実装/未検証。ローカルでは追加のAPI/登録テスト9件、既存の追加unittest17件、JavaScript構文チェック、wheelの静的ファイル同梱、ループバックHTTP実通信での登録・診断・SBOM取得を確認済み。ブラウザE2Eは実行環境にChromiumの実体がないため完了していない。
検出結果・SBOMにはファイル位置やライブラリ名が含まれるため、外部共有前に確認する。

```bash
python -m unittest discover -s tests -p test_dashboard.py -v
```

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

通常の診断APIでは任意URL/ファイルパスを受け付けない。リクエスト本文を対象指定に使用しない。別途、明示的に有効化されたローカルダッシュボードの登録APIだけが新しい許可対象を追加する。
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
通常診断APIからは依存情報サービスへの問い合わせやpip実行は行わない（既存の許可済みURLへのHEADは行う）。このローカルJSON取込方式の初期テストは架空JSONを使用した。任意オンライン依存検査の実機検証は上記を参照。


## v0.2.0: サプライチェーン検査の使い方

新機能は既存の許可済み対象の `scan` とAPIで動作する。SBOM生成はCLI専用。
診断中に外部コードの実行、パッケージインストール、依存関係の解決は行わない。

1. 対象アプリの仮想環境で既存の `dependency-audit --allow-network` を実行するか、pip-audit JSONを取得する。
   外部サービスにライブラリ名・バージョンを送る可能性があるため明示的な許可が必要。
2. CISAの[公式KEVカタログ](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)からJSONを取得する。
   例えば次のコマンドは公開カタログだけを取得する（利用者が手動で実行）。
   
   ```bash
   curl --fail --show-error --location --max-time 60 \
     https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
     --output kev.json
   ```

3. scope.local.json に許可された対象を登録する。

   ```json
   {
     "targets": {
       "my-app": {
         "authorized": true,
         "source": "../my-app",
         "dependency_report": "my-app-audit.json",
         "kev_catalog": "kev.json"
       }
     }
   }
   ```

4. 診断とSBOM出力を実行する。

   ```bash
   jun-audit scan --scope scope.local.json my-app --json
   jun-audit sbom --scope scope.local.json my-app --output my-app.sbom.json
   ```

SBOMは既存ファイルを上書きしない。部品ゼロでは終了コード2、ファイル書き込み失敗や設定エラーは3、
部品が存在して書き込みに成功したら0。ただし0は完全な棚卸しを保証しない。
SBOMには依存名・バージョンが含まれるので公開前に内容を確認する。

### 対応範囲と判定

- Python: pip-auditのJSONに含まれる実環境の部品、CVE/別名、修正版を読み込む。
  ルートの単純な `requirements.txt` の `name==version` と照合する。
  不一致・未監査の固定バージョン、範囲指定・マーカー・URL・ハッシュ・include等はunverifiedとして扱う。
  pyproject.tomlや他のロックファイルから依存解決することはしない。
- npm: ルートのpackage-lock.json v2/v3のpackagesからバージョン付き部品を抽出する。
  ワークスペース・リンク等は一部対象外。npmの脆弱性照会は未実装なのでunverified。
- SBOM: [CycloneDX 1.6 JSON仕様](https://cyclonedx.org/schema/bom-1.6.schema.json)に沿ったコンポーネント一覧を生成する。
  依存関係グラフ、ライセンス、ハッシュ、完全性の保証は未実装。
- KEV: pip-audit脆弱性IDまたはCVE別名を公式カタログのcveIDに完全一致で照合する。
  一致はdanger。カタログ欠落・形式不正、CVEなしの脆弱性、スキップ項目、発行日が未来または7日超の場合は、
  一致なしでもunverified。7日閾値は本ツールの保守的な設計でありCISA公式基準ではない。
  カタログの取得元・真正性・レポート鮮度は自動保証しない。KEV非掲載は安全を意味しない。
- Permission Scanner: 500件を上限とするファイルモードの検査と、Dockerfileの最終ステージUSER・
  GitHub Actionsの明示的permissions（workflow/job）の静的チェック。
  root指定、write-all、write scopeなどを警告する。必要な正当権限もあるため手動確認する。
  継承ユーザー・デフォルト権限が明示されない場合、解析不能なYAMLなどはunverified。
  Docker Compose、Kubernetes、IAM、ACL、実行時設定や複雑なDockerfile/YAMLは網羅しない。
- ソースは信頼されたローカルディレクトリ前提。既存のファイルサイズ・対象上限・読み取り専用設計を維持する。
  シンボリックリンクを辿らないが、並行変更への完全な対策は未実装。
- 新規検出ルールは形式ベースの候補で、秘密情報の有効性は確認しない。
  外部送信、資格情報の試行、秘密値の表示、Git履歴検査は行わない。

### v0.2.0の検証

追加テスト（架空の依存情報・CVE・カタログ・設定）:

```bash
python -m unittest discover -s tests -p test_supply_chain.py -v
python -m pytest -q
```

ローカル環境では新規unittest 11件成功、Pythonコンパイル成功。
pytest未導入・パッケージ取得不可のため既存pytest全体のローカル再実行は未確認。
GitHub Actionsでは既存テストと新規テストをPython 3.11/3.12で実行する構成。
実際のCISAデータ取得・外部脆弱性サービス接続・CycloneDX公式スキーマによる機械検証は未実施。
新規テストのCVEは架空であり、実際の悪用や製品脆弱性の主張ではない。

## GitHub Actionsで自動セキュリティ検査

このリポジトリでは `push`（GitHubにコミットを送信）、`pull_request`、
手動実行で `.github/workflows/security-audit.yml` が起動する。
ローカルでコミットしただけでは起動しない。

- GitHub-hosted runnerの隔離されたPython仮想環境でpipを更新し、`pyproject.toml` の通常依存と `deps` 追加依存をインストールして `pip check` を実行する。公開パッケージとしての本リポジトリ自身はインストールせず、チェックアウトのソースからCLIを実行する。
- pip-auditには `--allow-network` を明示し、インストール済みPythonライブラリ名とバージョンを外部サービスに照会。
  監査ツール自身の第三者依存も含むCI環境であり、チェックアウト本体は静的ソース検査対象（外部パッケージの照会対象外）。本番環境の完全な依存証拠ではない。すべてのインストール済み第三者分布を照会し、skipや脆弱性の除外は行わない。
- CISAの公開KEV JSONをHTTPSで取得。公式URLが失敗した場合はCISA公式GitHubミラーを使用する。架空データへの切替は行わない。
- チェックアウト済みソースのみを許可対象とし、Secret Scanner、Permission Scanner、依存関係とKEV照合を実行。
- 独立した `SAST (static review)` ジョブで、同じ許可済みチェックアウトをPython標準ライブラリのみで静的解析する。依存インストール、対象コードの実行・外部脆弱性サービス照会は行わない（runner準備と成果物アップロードはネットワークを使用する）。テスト・意図的なデモも含む。Job summaryに判定件数とカバレッジ、Artifactsの `jun-security-sast` に `sast.json` を7日間保存する。ソース本文・リテラルは出力しないが相対ファイル名が含まれる。警告・未検証は REVIEW（ジョブ成功）、実行失敗またはDANGERはジョブ失敗。SAST候補を脆弱性確定とせず、通常診断のゲートは維持する。
- ActionsのJob summaryに判定件数を表示。Artifactsの `jun-security-audit` に
  `audit.json` と `sbom.json` を7日間保存する。生のdependencyレポート、KEVカタログ、スコープ設定は公開しない。
  ファイル名や部品名自体が機密の場合もあるので、他リポジトリに転用する際は artifact のアクセス範囲を確認する。

CIゲート（ジョブの成功・失敗を決める条件）:

| 状態 | CI |
|---|---|
| danger（脆弱性、KEV一致など） | 失敗 |
| 依存レポート/KEVが欠落、不正、鮮度基準外など未検証 | 失敗 |
| 診断・SBOM実行エラー | 失敗 |
| その他のwarning/unverified | レビューが必要と表示、ジョブは成功 |
| 設定済み項目すべてpass | 成功 |

URLを登録していないためHTTP/TLSなどは今回の自動検査では意図的に未検証となる。
秘密候補・過剰権限は誤検出があり、警告として手動確認する。CIの成功は安全性保証ではない。
PRコードをCIで実行するため、信頼済みコードによる独立した証明ではない。
書き込みトークン、保存済み認証情報、リポジトリシークレット、pull_request_targetは利用しない。
新規workflowは参照時点のActions commit SHAに固定する。今後は更新時に検証する。

自動診断はこのリポジトリのみ設定済み。他リポジトリへの展開や必須チェック設定（ブランチ保護/ルールセット）は未実施。
CI失敗によってPRのマージを強制的に止めるには管理者が必須ステータスチェックとして設定する。

ローカルの追加テスト（外部サービス不要）:

```bash
python -m unittest discover -s tests -p test_ci_audit.py -v
python -m unittest discover -s tests -p test_ci_install_dependencies.py -v
python -m unittest discover -s tests -p test_ci_sast.py -v
```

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
秘密候補の位置のみ表示。v0.2ではOpenAI形式、Slack形式、Bearer、引用符なしの環境変数代入も候補とする。ファイル名自体に秘密情報を含めないこと。
ネットワークのソケットタイムアウトは5秒/操作。DNSや低速応答の総実行時間保証は未実装。
強制終了・分散レート制限・監査ログ・認証済み診断・ブラウザ診断・JS脆弱性診断・AI解析は未実装。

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
