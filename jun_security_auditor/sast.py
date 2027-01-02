"""Bounded, read-only source pattern review. No target execution or taint proof."""
import ast
from collections import Counter
from html.parser import HTMLParser
import os
from pathlib import Path
import re
import stat

from .local import SKIP
from .model import Finding, report

MAX_FILES = 300
MAX_DIRS = 300
MAX_ENTRIES = 10000
MAX_DEPTH = 24
MAX_FILE = 256 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_NODES = 30000
MAX_MATCHES = 200
SUPPORTED = {".py", ".js", ".mjs", ".cjs", ".html", ".htm"}
UNSUPPORTED = {".ts", ".tsx", ".jsx", ".vue", ".svelte"}
EXCLUDED = SKIP | {"env", ".tox", ".mypy_cache", ".ruff_cache", ".next", "vendor"}
RULES = {
    "sql-dynamic": ("CWE-89", "SQL execution with directly constructed query", "Use parameterized queries; allowlist identifiers that cannot be bound."),
    "shell-command": ("CWE-78", "Shell invocation or non-constant shell option", "Avoid shell interpretation; pass validated arguments as a list."),
    "dynamic-code": ("CWE-95", "Dynamic code evaluation API", "Replace dynamic evaluation with explicit dispatch or safe parsing."),
    "deserialization": ("CWE-502", "Potentially unsafe deserialization API", "Do not deserialize untrusted objects; prefer a schema-validated data format."),
    "tls-verification": ("CWE-295", "Explicitly disabled certificate verification", "Keep certificate and hostname verification enabled."),
    "archive-extraction": ("CWE-22", "Archive extraction without explicit data filter", "Validate archive member destinations and link handling; use a safe extraction filter where supported."),
    "dom-html": ("CWE-79", "HTML-writing DOM sink", "Prefer textContent or DOM creation; sanitize untrusted markup with an appropriate library."),
    "weak-hash": ("CWE-328", "MD5 or SHA-1 hash constructor", "Use modern algorithms for security-sensitive purposes; verify whether this use is a non-security checksum."),
}
IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    return ""


def dynamic_sql(node):
    # Direct expression patterns, not a taint or sanitizer decision.
    return isinstance(node, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in node.values) or (
        isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)) and
        not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    ) or (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format")


def python_candidates(text):
    tree = ast.parse(text)
    nodes = []
    for node in ast.walk(tree):
        if len(nodes) >= MAX_NODES:
            raise ValueError("AST node limit")
        nodes.append(node)
    # A single simple assignment within the same lexical scope is a useful
    # additional hint. Ambiguous/reassigned names are not followed.
    scopes = {}
    assignments = {}
    stack = [(tree, tree)]
    while stack:
        node, scope = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            scope = node
        scopes[node] = scope
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            names = node.targets if isinstance(node, ast.Assign) else [node.target]
            for name in names:
                if isinstance(name, ast.Name):
                    val = node.value if isinstance(node, (ast.Assign, ast.AnnAssign)) else None
                    assignments.setdefault((scope, name.id), []).append((node.lineno, val))
        stack.extend((child, scope) for child in ast.iter_child_nodes(node))
    aliases = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for name in node.names:
                aliases[name.asname or name.name.split(".")[0]] = name.name if name.asname else name.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for name in node.names:
                if name.name != "*":
                    aliases[name.asname or name.name] = node.module + "." + name.name

    def resolve(name):
        first, *rest = name.split(".")
        return ".".join([aliases.get(first, first), *rest])

    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        raw = dotted(node.func)
        name = resolve(raw)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        keywords = {k.arg: k.value for k in node.keywords if k.arg}
        line = node.lineno
        if attr in {"execute", "executemany", "executescript"} and node.args:
            query = node.args[0]
            if isinstance(query, ast.Name):
                binds = assignments.get((scopes[node], query.id), [])
                if len(binds) == 1 and binds[0][0] < line:
                    query = binds[0][1]
            if dynamic_sql(query):
                yield "sql-dynamic", line
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            yield "dynamic-code", line
        if name in {"os.system", "os.popen"} or (
            name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"}
            and "shell" in keywords and not (isinstance(keywords["shell"], ast.Constant) and keywords["shell"].value is False)
        ):
            yield "shell-command", line
        if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "marshal.load", "marshal.loads",
                    "yaml.unsafe_load", "yaml.unsafe_load_all"}:
            yield "deserialization", line
        if name in {"yaml.load", "yaml.load_all"}:
            loader = keywords.get("Loader", node.args[1] if len(node.args) > 1 else None)
            if resolve(dotted(loader)) not in {"yaml.SafeLoader", "yaml.CSafeLoader"}:
                yield "deserialization", line
        if ((name.split(".")[0] in {"requests", "httpx"} and
                isinstance(keywords.get("verify"), ast.Constant) and keywords["verify"].value is False)
                or name == "ssl._create_unverified_context"):
            yield "tls-verification", line
        if attr == "extractall":
            # A keyword alone is not evidence of a safe extraction policy.
            # Only the explicit built-in "data" filter is recognized here;
            # custom callables and dynamic expressions need manual review.
            extraction_filter = keywords.get("filter")
            if not (isinstance(extraction_filter, ast.Constant) and extraction_filter.value == "data"):
                yield "archive-extraction", line
        if name in {"hashlib.md5", "hashlib.sha1"}:
            yield "weak-hash", line


def js_tokens(text):
    """Small lexical heuristic; not an ECMAScript parser. Do not execute or interpolate."""
    i = 0
    line = 1
    tokens = []
    n = len(text)
    while i < n:
        if len(tokens) >= MAX_NODES:
            raise ValueError("JS token limit")
        ch = text[i]
        if ch.isspace():
            line += ch == "\n"
            i += 1
            continue
        if text.startswith("//", i) or (i == 0 and text.startswith("#!", i)):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise ValueError("Unterminated comment")
            line += text.count("\n", i, end + 2)
            i = end + 2
            continue
        if ch in ("'", '"', "`"):
            start_line = line
            quote = ch
            i += 1
            dynamic = False
            while i < n and text[i] != quote:
                if text[i] == "\\":
                    if i + 1 >= n:
                        raise ValueError("Unterminated escape")
                    line += text[i + 1] == "\n"
                    i += 2
                    continue
                if quote == "`" and text.startswith("${", i):
                    dynamic = True
                if quote != "`" and text[i] in "\r\n":
                    raise ValueError("Unterminated string")
                line += text[i] == "\n"
                i += 1
            if i == n:
                raise ValueError("Unterminated literal")
            tokens.append(("<template>" if dynamic else "<literal>", start_line))
            i += 1
            continue
        # Common regex-literal contexts only (division/regex distinction is heuristic).
        if ch == "/" and (not tokens or tokens[-1][0] in {"=", "(", "[", ",", ":", "return", "=>", "!"}):
            i += 1
            char_class = False
            while i < n and text[i] not in "\r\n":
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "[":
                    char_class = True
                elif text[i] == "]":
                    char_class = False
                elif text[i] == "/" and not char_class:
                    break
                i += 1
            if i >= n or text[i] != "/":
                raise ValueError("Unsupported regex literal")
            i += 1
            while i < n and text[i].isascii() and text[i].isalpha():
                i += 1
            tokens.append(("<literal>", line))
            continue
        match = IDENT.match(text, i)
        if match:
            tokens.append((match.group(), line))
            i = match.end()
            continue
        op = next((v for v in ("===", "!==", "==", "!=", "=>", "+=", "-=", "??=", "&&=", "||=") if text.startswith(v, i)), ch)
        tokens.append((op, line))
        i += len(op)
    return tokens


# Use a distinct marker unlikely to collide with a source identifier, not a raw literal.
def js_candidates(text, counts):
    tokens = js_tokens(text)
    counts["template_literals"] += sum(t[0] == "<template>" for t in tokens)
    for i, (value, line) in enumerate(tokens):
        before = tokens[i - 1][0] if i else None
        following = [t[0] for t in tokens[i + 1:i + 4]]
        if value in {"innerHTML", "outerHTML"} and before in {".", "?."} and following:
            if following[0] in {"+=", "??=", "&&=", "||="}:
                yield "dom-html", line
            elif following[0] == "=" and len(following) >= 2:
                if following[1] != "<literal>":
                    yield "dom-html", line
                elif len(following) >= 3 and following[2] not in {";", "}", ")"}:
                    # A new identifier on the next line can start a new
                    # statement (automatic semicolon insertion). Do not
                    # suppress continuations such as +, (, [, . or in.
                    next_token, next_line = tokens[i + 3]
                    literal_line = tokens[i + 2][1]
                    starts_statement = (
                        next_line > literal_line
                        and IDENT.fullmatch(next_token)
                        and next_token not in {"in", "instanceof"}
                    )
                    if not starts_statement:
                        yield "dom-html", line
        if value in {"insertAdjacentHTML", "write", "writeln"} and before == "." and following[:1] == ["("]:
            if value == "insertAdjacentHTML" or (i >= 2 and tokens[i - 2][0] == "document"):
                yield "dom-html", line
        if value in {"eval", "Function"} and following[:1] == ["("]:
            yield "dynamic-code", line


class InlineScripts(HTMLParser):
    """Only inline classic/module JavaScript; no external script resolution."""
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.active = False
        self.blocks = []
        self.omitted = 0

    def handle_starttag(self, tag, attrs):
        if any(k.startswith("on") for k, _ in attrs):
            self.omitted += 1
        if tag == "script":
            attrs = dict(attrs)
            kind = (attrs.get("type") or "").strip().lower()
            self.active = "src" not in attrs and kind in {"", "module", "text/javascript", "application/javascript"}
            if not self.active:
                self.omitted += 1

    def handle_endtag(self, tag):
        if tag == "script":
            self.active = False

    def handle_data(self, data):
        if self.active:
            self.blocks.append((self.getpos()[0] - 1, data))


def scan_source(target_id, root: Path | None):
    counts = Counter()
    findings = []
    seen = set()

    def emit(rule, relative, line):
        key = (rule, relative, line)
        if key in seen:
            return
        if len(findings) >= MAX_MATCHES:
            counts["findings_limited"] += 1
            return
        seen.add(key)
        cwe, title, advice = RULES[rule]
        location = relative.encode("unicode_escape").decode("ascii")[:500]
        findings.append(Finding("sast." + rule, "warning", f"{location}:{line}: {cwe} — {title} (candidate).", advice))

    def inspect(fd, relative, suffix, expected):
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (st.st_dev, st.st_ino) != (expected.st_dev, expected.st_ino):
            raise ValueError("Not unchanged regular file")
        if st.st_size > MAX_FILE or counts["bytes"] + st.st_size > MAX_TOTAL:
            raise ValueError("Size limit")
        available = min(MAX_FILE, MAX_TOTAL - counts["bytes"])
        data = b""
        with os.fdopen(os.dup(fd), "rb") as file:
            data = file.read(available + 1)
        counts["bytes"] += min(len(data), available)
        if len(data) > available:
            raise ValueError("Size limit")
        text = data.decode("utf-8-sig")
        if "\x00" in text:
            raise ValueError("Binary input")
        if suffix == ".py":
            for rule, line in python_candidates(text):
                emit(rule, relative, line)
            counts["python"] += 1
        elif suffix in {".html", ".htm"}:
            parser = InlineScripts()
            parser.feed(text)
            parser.close()
            counts["omitted_html"] += parser.omitted
            if parser.active:
                raise ValueError("Unterminated inline script")
            for offset, script in parser.blocks:
                counts["inline_scripts"] += 1
                for rule, line in js_candidates(script, counts):
                    emit(rule, relative, line + offset)
            counts["html"] += 1
        else:
            for rule, line in js_candidates(text, counts):
                emit(rule, relative, line)
            counts["javascript"] += 1
        counts["checked"] += 1

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

    def walk(fd, prefix="", depth=0):
        if depth > MAX_DEPTH or counts["dirs"] >= MAX_DIRS:
            counts["limited"] += 1
            return
        counts["dirs"] += 1
        with os.scandir(fd) as entries:
            batch = []
            for entry in entries:
                if counts["entries"] >= MAX_ENTRIES:
                    counts["limited"] += 1
                    break
                counts["entries"] += 1
                batch.append(entry.name)
        for name in sorted(batch):
            if counts["attempted"] >= MAX_FILES or counts["bytes"] >= MAX_TOTAL or len(findings) >= MAX_MATCHES:
                counts["limited"] += 1
                return
            relative = prefix + name
            suffix = Path(name).suffix.lower()
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    counts["symlinks"] += 1
                elif stat.S_ISDIR(st.st_mode):
                    if name in EXCLUDED:
                        counts["excluded_dirs"] += 1
                        continue
                    child = os.open(name, dir_flags, dir_fd=fd)
                    try:
                        actual = os.fstat(child)
                        if (actual.st_dev, actual.st_ino) != (st.st_dev, st.st_ino):
                            raise ValueError("Directory changed")
                        walk(child, relative + "/", depth + 1)
                    finally:
                        os.close(child)
                elif suffix in UNSUPPORTED:
                    counts["unsupported"] += 1
                elif suffix in SUPPORTED:
                    counts["attempted"] += 1
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                        raise ValueError("Not regular or hardlinked")
                    child = os.open(name, file_flags, dir_fd=fd)
                    try:
                        inspect(child, relative, suffix, st)
                    finally:
                        os.close(child)
            except (OSError, ValueError, UnicodeError, SyntaxError, RecursionError, OverflowError):
                counts["skipped"] += 1

    try:
        if root is None:
            raise ValueError("No source")
        fd = os.open(root, dir_flags)
        try:
            walk(fd)
        finally:
            os.close(fd)
    except (OSError, ValueError, RecursionError):
        counts["skipped"] += 1

    partial = not (counts["python"] or counts["javascript"] or counts["inline_scripts"]) or any(counts[k] for k in ("skipped", "unsupported", "symlinks", "limited", "findings_limited", "omitted_html", "template_literals"))
    findings.append(Finding("sast.coverage", "unverified" if partial else "pass",
        f'{counts["checked"]} supported files inspected; {len(findings)} candidate(s); {counts["skipped"]} skipped, {counts["unsupported"]} unsupported JS-family files, {counts["symlinks"]} symlinks, {counts["excluded_dirs"]} excluded directories, {counts["omitted_html"]} omitted HTML script/handler locations, {counts["template_literals"]} template interpolations not analyzed internally; limits {"reached" if counts["limited"] or counts["findings_limited"] else "not reached"}.',
        "Coverage is limited to selected syntax patterns. Review unsupported languages, excluded directories and runtime/data flow separately."))
    result = report(target_id, findings)
    result["mode"] = "sast"
    result["sast_summary"] = {"checked": counts["checked"], "python": counts["python"], "javascript": counts["javascript"], "html": counts["html"], "inline_scripts": counts["inline_scripts"],
                              "candidates": len(findings) - 1, "partial": partial, "rule_count": len(RULES)}
    result["limitations"] = [
        "Local static pattern review only: no target execution, imports, HTTP requests, or source upload.",
        "Python AST with simple import aliases; no full name binding, data flow, sanitization or exploitability analysis. SQL checks use direct expressions or one simple preceding assignment in the same lexical scope; flow/branch semantics are not analyzed.",
        "JavaScript lexical heuristics and inline classic/module scripts in HTML; not a full ECMAScript parser. Regex/template syntax, computed properties and framework flows can be missed or misclassified.",
        "Unsupported TS/JSX/framework files, external scripts, event attributes, non-UTF8, symlinks and oversized files are not analyzed.",
        "Warnings are review candidates, not confirmed vulnerabilities or CVSS scores. PASS refers only to selected pattern coverage, not safety.",
        "File and directory budgets apply; trusted local filesystem only. File contents and literal values are not reported. Relative filenames may themselves be sensitive."
    ]
    return result
