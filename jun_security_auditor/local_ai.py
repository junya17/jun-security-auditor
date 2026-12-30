"""Opt-in generic remediation explanations via a trusted local Ollama instance."""
import http.client
import json

from .sast import RULES

MODELS = ("qwen2.5-coder:7b", "qwen2.5-coder:3b")
MAX_RESPONSE = 128 * 1024
MAX_TEXT = 12000
TIMEOUT = 120  # socket inactivity timeout, not a total wall-clock deadline
# Maintained, deterministic Japanese guidance. No project-specific input.
TOPICS = {
    "sast.sql-dynamic": "CWE-89: SQLを文字列連結で組み立てる候補。外部入力がSQL構文を変える可能性があります。値はプレースホルダとパラメータで渡し、識別子は許可リストで制限します。実際の入力経路を確認し、テストと再診断を行います。",
    "sast.shell-command": "CWE-78: シェルを経由するコマンド実行候補。外部入力がコマンドとして解釈される可能性があります。シェルを使わず引数リストで呼び出し、引数を検証します。実際の入力経路と権限を確認します。",
    "sast.dynamic-code": "CWE-95: 動的コード評価候補。信頼できない文字列が命令になる可能性があります。用途に応じてデータの構文解析や明示的な関数選択に置き換え、想定外入力を拒否します。",
    "sast.deserialization": "CWE-502: 安全でないデシリアライズの候補。信頼できないデータの復元時に意図しない処理が起きる可能性があります。JSONなどのデータ形式とスキーマ検証を優先し、データの出所と復元処理を確認します。",
    "sast.tls-verification": "CWE-295: 証明書検証を無効化する候補。接続先の真正性を確認できなくなる可能性があります。証明書とホスト名の検証を有効にし、正しい信頼ストアを使います。正常な接続と無効な証明書の拒否をテストします。",
    "sast.archive-extraction": "CWE-22: アーカイブ展開のパス制限不足の候補。意図しない場所への書き込みやリンクの問題につながる可能性があります。対応する安全な展開フィルタを使い、展開先・リンク・容量を検証します。",
    "sast.dom-html": "CWE-79: HTMLを書き込むDOM操作の候補。信頼できない入力がHTMLとして解釈されるとXSSにつながる可能性があります。単なる文字表示には textContent、構造には createElement を使います。HTMLを許可する必要がある場合だけ、適切なサニタイザで処理したHTMLを安全な文脈で使用します。入力元と実際の処理経路を確認して再検査します。",
    "sast.weak-hash": "CWE-328: MD5またはSHA-1使用の候補。安全性を目的とする場合、衝突などへの耐性が不足する可能性があります。用途に合う現代的な方式を選び、パスワードには専用の強固なハッシュ方式を使います。非セキュリティ用途のチェックサムか確認します。",
    "dependency.vulnerability": "依存ライブラリの既知アドバイザリ一致。実際の利用方法・影響範囲・修正版を提供元の情報で確認し、適切な更新後に回帰テストと再診断を行います。一致は悪用の証明ではありません。",
    "dependency.online.match": "OSVのパッケージ名・バージョンに基づくアドバイザリ一致。元のアドバイザリで対象条件と修正版を確認し、更新後に回帰テストと再診断を行います。実際の悪用可能性は別途確認します。",
    "kev.match": "依存ライブラリに関連付けられたCVEがCISA KEVに掲載されています。提供元の情報で適用条件を確認し、優先的に対策・再検査します。一致だけでこの環境の侵害は断定できません。",
}
assert {"sast." + rule for rule in RULES} <= TOPICS.keys()
SYSTEM = (
    "あなたは防御側のソフトウェアセキュリティ講師です。"
    "回答は日本語のみで、自然な日本語の文章にしてください。中国語や英語の説明文は書かないでください。"
    "CWE、API名、コード識別子などの技術用語は原語で構いません。"
    "提示された一般的な検出ルールだけについて、次の順序で簡潔に説明します。"
    "見出しは「原因」「危険性」「安全な修正例」「再検査方法」の4つです。"
    "各見出しの説明は日本語の2〜3文まで。修正例は防御目的の架空の例のみ。"
    "攻撃手順、実際の脆弱性の断定、架空のCVEやCVSS、具体的な修正版の捏造、"
    "保護機能の無効化はしないでください。確認が必要な点を明示してください。"
    "ツールの呼び出し、コードの自動実行、ファイルの変更はしません。"
)


class LocalAIError(Exception):
    """Safe, generic failure; never include the daemon response or raw exception."""


def explain(model: str, check: str) -> dict:
    if model not in MODELS or check not in TOPICS:
        raise ValueError("Unsupported local AI model or rule")
    # The entire prompt is controlled by the application: no request text, paths,
    # source code, URLs, package names, advisory IDs, tokens, or report evidence.
    payload = json.dumps({
        "model": model,
        "stream": False,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": TOPICS[check]},
        ],
        "options": {"temperature": 0.1, "num_predict": 850, "num_ctx": 4096},
        "keep_alive": "0",
    }).encode("utf-8")
    # A fixed loopback IP and path; HTTPConnection does not follow redirects or
    # honor HTTP proxy environment variables. Trust the local Ollama daemon.
    conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=TIMEOUT)
    try:
        conn.request("POST", "/api/chat", body=payload,
                     headers={"Content-Type": "application/json", "Accept": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise LocalAIError("Local model unavailable")
        if response.getheader("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            raise LocalAIError("Unexpected local response")
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise LocalAIError("Local response too large")
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("model") != model or data.get("done") is not True:
            raise LocalAIError("Incomplete or unexpected local response")
        message = data.get("message")
        if (not isinstance(message, dict) or message.get("role") != "assistant"
                or message.get("tool_calls") or not isinstance(message.get("content"), str)):
            raise LocalAIError("Invalid local response")
        answer = message["content"].strip()
        if not answer or len(answer) > MAX_TEXT:
            raise LocalAIError("Empty or oversized local explanation")
        return {"model": model, "check": check, "explanation": answer, "reference_ja": TOPICS[check],
                "truncated": data.get("done_reason") == "length",
                "kind": "generic-ai-guidance"}
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise LocalAIError("Local AI unavailable or invalid response") from None
    finally:
        conn.close()
