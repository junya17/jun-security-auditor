"""Opt-in generic remediation explanations via a trusted local Ollama instance."""
import http.client
import json

from .sast import RULES

MODELS = ("qwen2.5-coder:7b", "qwen2.5-coder:3b")
MAX_RESPONSE = 128 * 1024
MAX_TEXT = 12000
TIMEOUT = 120  # socket inactivity timeout, not a total wall-clock deadline
TOPICS = {
    **{"sast." + rule: f"{cwe}: {title}. {advice}"
       for rule, (cwe, title, advice) in RULES.items()},
    "dependency.vulnerability": "Known dependency advisory match. Verify affected versions and conditions in the original advisory, test an appropriate patched version, and scan again.",
    "dependency.online.match": "OSV package-version advisory match. Review the original advisory, affected usage, and patched versions; do not assume actual exploitability.",
    "kev.match": "A dependency-associated CVE matches CISA KEV. Prioritize advisory review and authorized remediation; a match does not prove compromise.",
}
SYSTEM = (
    "You are a defensive software security educator. Respond in Japanese. "
    "Explain only the supplied generic security rule, not a specific project. "
    "Use four sections: 原因, 危険性, 安全な修正例, 再検査方法. "
    "Give only defensive examples with fictional placeholders. Do not supply exploitation steps, "
    "claim a confirmed vulnerability, invent CVEs, CVSS, or exact fixed versions, or suggest "
    "disabling security protections. Explain what remains unknown and needs human verification. "
    "No tools, commands to execute automatically, or file modifications."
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
        "options": {"temperature": 0.2, "num_predict": 850, "num_ctx": 4096},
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
        return {"model": model, "check": check, "explanation": answer,
                "truncated": data.get("done_reason") == "length",
                "kind": "generic-ai-guidance"}
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise LocalAIError("Local AI unavailable or invalid response") from None
    finally:
        conn.close()
