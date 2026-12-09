"""Assembles one `ContextBundle` per finding. tree-sitter and file reads only.

Every read goes through `sift.paths` for traversal safety. Every retrieved
span is redacted before it is attached to the bundle. Nothing here calls a
model, and `tests/test_no_llm.py` enforces that at the module level, not just
by convention.

Scope, stated rather than hidden: this is a best-effort AST builder over
Python, JavaScript, TypeScript, TSX, Go, and Java, not a whole-program analysis. Caller
and callee resolution search the project files under the repo root by name,
which can both miss a dynamically-constructed call and occasionally match an
unrelated same-named function elsewhere in the project. That imprecision is
exactly why D6's completeness signal exists — a bundle built this way must say
what it is unsure of, not present a guess as fact.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from tree_sitter import Node

from sift.context import queries
from sift.context.queries import CallExpr, FunctionDef, LanguageName
from sift.context.redact import redact_span
from sift.ingest.fingerprint import FindingRef
from sift.models.context import (
    CallerSearch,
    CallSite,
    CodeSpan,
    CompletenessReason,
    ContextBundle,
    EntrypointKind,
    FileClass,
    Reachability,
    RedactedSecret,
    SanitizerCall,
    TruncatedCaller,
    completeness_from,
)
from sift.models.verdict import FileLineRef
from sift.paths import UnsafePathError, read_text_full, resolve
from sift.prefilter.classify import GENERATED_DIRS, VENDOR_DIRS, classify

#: See decision D7 in docs/ARCHITECTURE.md. Direct caller, and one hop beyond
#: it — deeper reachability reasoning is Reachability's targeted entrypoint
#: search, not a wider breadth-first walk of this list.
HOP_LIMIT = 2

#: Total CodeSpans materialized across the whole caller-graph walk, shared
#: across both hops rather than a per-hop cap that would multiply out.
SPAN_BUDGET = 20

#: Above this many direct callers, the search is refused rather than
#: partially sampled — see D7 for why partial enumeration would be worse than
#: an honest refusal here.
DIRECT_CALLER_REFUSE_THRESHOLD = 50

#: Decorator text fragments recognized as marking an entrypoint. Matched as a
#: substring of the decorator's own source text — a best-effort heuristic,
#: not a framework-aware parser. A decorator this misses simply leaves
#: entrypoint_kind at UNKNOWN and externally_reachable at None; it is never
#: read as "not an entrypoint".
_ENTRYPOINT_DECORATORS: tuple[tuple[str, EntrypointKind], ...] = (
    (".route(", EntrypointKind.HTTP_HANDLER),
    (".get(", EntrypointKind.HTTP_HANDLER),
    (".post(", EntrypointKind.HTTP_HANDLER),
    (".put(", EntrypointKind.HTTP_HANDLER),
    (".delete(", EntrypointKind.HTTP_HANDLER),
    (".patch(", EntrypointKind.HTTP_HANDLER),
    ("@app.", EntrypointKind.HTTP_HANDLER),
    ("click.command", EntrypointKind.CLI_ARGUMENT),
    ("app.cli.command", EntrypointKind.CLI_ARGUMENT),
    (".task(", EntrypointKind.QUEUE_CONSUMER),
    ("celery", EntrypointKind.QUEUE_CONSUMER),
    # NestJS decorators
    ("@Get(", EntrypointKind.HTTP_HANDLER),
    ("@Post(", EntrypointKind.HTTP_HANDLER),
    ("@Put(", EntrypointKind.HTTP_HANDLER),
    ("@Delete(", EntrypointKind.HTTP_HANDLER),
    ("@Patch(", EntrypointKind.HTTP_HANDLER),
    ("@All(", EntrypointKind.HTTP_HANDLER),
    ("@Options(", EntrypointKind.HTTP_HANDLER),
    ("@Head(", EntrypointKind.HTTP_HANDLER),
    ("@Sse(", EntrypointKind.HTTP_HANDLER),
    ("@MessagePattern(", EntrypointKind.QUEUE_CONSUMER),
    ("@EventPattern(", EntrypointKind.QUEUE_CONSUMER),
    ("@GrpcMethod(", EntrypointKind.RPC_HANDLER),
    ("@Cron(", EntrypointKind.SCHEDULED_JOB),
    ("@Interval(", EntrypointKind.SCHEDULED_JOB),
    ("@Timeout(", EntrypointKind.SCHEDULED_JOB),
)

#: Known-safe Python functions, matched by bare call name. `confirmed=True` is
#: only ever set for a known-trusted sanitizer OR a project-defined function
#: whose own body was actually read (see `_check_sanitizers`) — never for an
#: unresolved name that merely looks like a sanitizer.
_PYTHON_TRUSTED_SANITIZER_NAMES = frozenset({"quote", "escape", "quote_plus", "shlex_quote"})

_JS_TRUSTED_BARE_SANITIZERS = frozenset({"escapeHtml", "escapeHTML"})
_VALIDATOR_METHODS = frozenset(
    {
        "escape",
        "trim",
        "ltrim",
        "rtrim",
        "stripLow",
        "whitelist",
        "blacklist",
        "normalizeEmail",
        "toInt",
        "toFloat",
        "toBoolean",
        "toDate",
        "isEmail",
        "isURL",
        "isUUID",
        "isInt",
        "isFloat",
        "isNumeric",
        "isAlphanumeric",
        "isAlpha",
        "isHexadecimal",
        "isJWT",
        "isJSON",
        "isIP",
        "isPort",
        "isMACAddress",
        "isSlug",
        "isDecimal",
        "isBoolean",
        "isIn",
        "matches",
    }
)
_NON_ZOD_PARSE_CALLEES = frozenset(
    {
        "JSON.parse",
        "Date.parse",
        "Number.parseInt",
        "Number.parseFloat",
        "path.parse",
        "url.parse",
        "URL.parse",
        "qs.parse",
        "querystring.parse",
        "cookie.parse",
        "semver.parse",
        "yaml.parse",
        "YAML.parse",
        "toml.parse",
        "xml.parse",
    }
)

_PYTHON_EXTENSIONS = frozenset({".py", ".pyi"})
_JS_TS_EXTENSIONS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx"})
_GO_EXTENSIONS = frozenset({".go"})
_JAVA_EXTENSIONS = frozenset({".java"})

_GO_HTTP_ALWAYS_METHODS = frozenset({"HandleFunc", "Handle"})
_GO_HTTP_UPPER_METHODS = frozenset(
    {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "Any"}
)
_GO_HTTP_LOWER_METHODS = frozenset({"Get", "Post", "Put", "Delete", "Patch", "Use"})
_GO_HTTP_RECEIVER_NAMES = frozenset(
    {"r", "router", "mux", "gin", "engine", "group", "api", "v1", "v2", "e", "app", "chi", "http"}
)
_GO_TRUSTED_SANITIZERS = frozenset(
    {
        "html.EscapeString",
        "url.QueryEscape",
        "url.PathEscape",
        "filepath.Clean",
        "template.HTMLEscapeString",
        "template.JSEscapeString",
    }
)

_JAVA_HTTP_ANNOTATIONS = frozenset(
    {
        "GetMapping",
        "PostMapping",
        "PutMapping",
        "DeleteMapping",
        "PatchMapping",
        "RequestMapping",
        "GET",
        "POST",
        "PUT",
        "DELETE",
        "PATCH",
        "HEAD",
        "OPTIONS",
        "Path",
    }
)
_JAVA_QUEUE_ANNOTATIONS = frozenset(
    {"KafkaListener", "RabbitListener", "JmsListener", "SqsListener"}
)
_JAVA_SCHEDULED_ANNOTATIONS = frozenset({"Scheduled"})
_JAVA_RPC_ANNOTATIONS = frozenset({"PayloadRoot", "SoapAction"})
_JAVA_SERVLET_METHODS = frozenset(
    {"doGet", "doPost", "doPut", "doDelete", "doHead", "doOptions", "doTrace", "service"}
)

_JS_HTTP_ROUTE_METHODS = frozenset(
    {"get", "post", "put", "delete", "patch", "all", "options", "head", "use"}
)
_JS_HTTP_RECEIVER_NAMES = frozenset({"app", "router", "fastify", "server", "route", "api", "http"})
_JS_CLI_METHODS = frozenset({"action", "command"})
_NEXT_APP_ROUTE_FILES = frozenset(
    {"route.ts", "route.tsx", "route.js", "route.jsx", "route.mts", "route.mjs"}
)
_NEXT_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_SKIP_WALK_DIRS = VENDOR_DIRS | GENERATED_DIRS | {".git", ".gradle"}

#: How many files the project scan will look at. Bounded so a caller search
#: against an enormous checkout cannot become the slow stage; exceeding it is
#: not itself a correctness problem since caller search is best-effort already.
MAX_PROJECT_FILES = 500


@dataclass
class _Ctx:
    """Mutable state threaded through one bundle build. Not exported."""

    repo_root: Path
    reasons: set[CompletenessReason]
    redactions: list[RedactedSecret]
    spans_used: int = 0


def _ecosystem_extensions(language: LanguageName) -> frozenset[str]:
    if language == "python":
        return _PYTHON_EXTENSIONS
    if language == "go":
        return _GO_EXTENSIONS
    if language == "java":
        return _JAVA_EXTENSIONS
    return _JS_TS_EXTENSIONS


def _project_files(repo_root: Path, language: LanguageName) -> list[Path]:
    """Every ecosystem source file under `repo_root`, vendored/generated skipped.

    Skipping them is a relevance and performance improvement, not a
    correctness requirement — classify() is already trusted for this in
    Stage 1, so this reuses it rather than re-deriving the same rule, while
    pruning known vendored/generated directories before walking them.
    """
    exts = _ecosystem_extensions(language)
    files: list[Path] = []
    for root_dir, dirs, filenames in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d.lower() not in _SKIP_WALK_DIRS)
        base = Path(root_dir)
        for name in sorted(filenames):
            path = base / name
            if path.suffix.lower() not in exts:
                continue
            try:
                relative = path.relative_to(repo_root).as_posix()
            except ValueError:  # pragma: no cover - os.walk yields children
                continue
            found = classify(relative)
            if found.file_class.value in ("VENDORED", "GENERATED"):
                continue
            files.append(path)
            if len(files) >= MAX_PROJECT_FILES:
                return files
    return files


def _redact_span(ctx: _Ctx, span: CodeSpan) -> CodeSpan:
    """Redact secrets from `span` and record any redactions on `ctx`."""
    redacted, secrets = redact_span(span)
    ctx.redactions.extend(secrets)
    return redacted


def _make_span(
    ctx: _Ctx, path: str, source: bytes, fn: FunctionDef, language: LanguageName
) -> CodeSpan:
    """A redacted CodeSpan for one function definition."""
    span = CodeSpan(
        path=path,
        start_line=fn.start_line,
        end_line=fn.end_line,
        source=source[fn.start_byte : fn.end_byte].decode("utf-8", errors="replace"),
        symbol=fn.name,
        language=language,
    )
    ctx.spans_used += 1
    return _redact_span(ctx, span)


def _make_module_span(
    ctx: _Ctx, path: str, text: str, line: int, language: LanguageName
) -> CodeSpan | None:
    """A bounded, redacted module-scope CodeSpan centered on `line`."""
    lines = text.splitlines()
    total_lines = len(lines)
    if total_lines == 0 or line < 1 or line > total_lines:
        return None
    if total_lines <= SPAN_BUDGET:
        start_line, end_line = 1, total_lines
    else:
        half = SPAN_BUDGET // 2
        start_line = max(1, line - half)
        end_line = min(total_lines, start_line + SPAN_BUDGET - 1)
        if end_line == total_lines:
            start_line = max(1, end_line - SPAN_BUDGET + 1)
    span = CodeSpan(
        path=path,
        start_line=start_line,
        end_line=end_line,
        source="\n".join(lines[start_line - 1 : end_line]),
        symbol="<module>",
        language=language,
    )
    return _redact_span(ctx, span)


def _entrypoint_kind(decorators: tuple[str, ...]) -> EntrypointKind | None:
    for decorator in decorators:
        for needle, kind in _ENTRYPOINT_DECORATORS:
            if needle in decorator:
                return kind
    return None


def _node_text(node: Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _function_ast_node(root: Node, fn: FunctionDef) -> Node | None:
    """Recover the AST node for `fn` using its body span so decorators never skew it."""
    body = root.descendant_for_byte_range(fn.body_start_byte, fn.end_byte)
    if body is None:
        return None
    node = body.parent
    while node is not None and node.type not in (
        "function_declaration",
        "generator_function_declaration",
        "method_definition",
        "arrow_function",
        "function_expression",
        "generator_function",
        "method_declaration",
        "func_literal",
        "constructor_declaration",
        "compact_constructor_declaration",
        "lambda_expression",
    ):
        node = node.parent
    return node


def _is_js_http_route_call(call_node: Node, source: bytes) -> EntrypointKind | None:
    """Classify an Express/Fastify/CLI `call_expression` from its receiver and args."""
    callee = call_node.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return None
    prop_node = callee.child_by_field_name("property")
    obj_node = callee.child_by_field_name("object")
    if prop_node is None or obj_node is None:
        return None
    prop = _node_text(prop_node, source)
    if prop in _JS_CLI_METHODS:
        return EntrypointKind.CLI_ARGUMENT

    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return None

    if prop == "route":
        # Fastify `fastify.route({ method, url, handler })` or Express `app.route('/x').get(...)`
        for child in args_node.named_children:
            if child.type == "object":
                return EntrypointKind.HTTP_HANDLER
        return None

    if prop not in _JS_HTTP_ROUTE_METHODS:
        return None

    obj_tail = _node_text(obj_node, source).rsplit(".", 1)[-1].lower()
    if obj_tail in _JS_HTTP_RECEIVER_NAMES:
        return EntrypointKind.HTTP_HANDLER

    if obj_node.type == "call_expression":
        # e.g. app.route("/users").get(handler)
        inner_fn = obj_node.child_by_field_name("function")
        if inner_fn is not None and _node_text(inner_fn, source).endswith(".route"):
            return EntrypointKind.HTTP_HANDLER

    first_arg = args_node.named_children[0] if args_node.named_children else None
    if first_arg is not None and first_arg.type in ("string", "template_string"):
        arg_text = _node_text(first_arg, source).strip("\"'`")
        if arg_text.startswith("/"):
            return EntrypointKind.HTTP_HANDLER
    return None


def _inline_js_callback_entrypoint(fn_node: Node, source: bytes) -> EntrypointKind | None:
    """Detect Express/Fastify/CLI inline callback entrypoints (`app.get('/x', fn)`)."""
    cur: Node | None = fn_node.parent
    in_handler_pair = False
    while cur is not None:
        if cur.type == "pair":
            key = cur.child_by_field_name("key")
            if key is not None and _node_text(key, source) in ("handler", "preHandler"):
                in_handler_pair = True
            cur = cur.parent
            continue
        if cur.type in ("object", "arguments"):
            cur = cur.parent
            continue
        if cur.type == "call_expression":
            kind = _is_js_http_route_call(cur, source)
            if kind is None:
                return None
            # For `.route({...})`, require the callback to live on `handler`/`preHandler`.
            callee = cur.child_by_field_name("function")
            prop = callee.child_by_field_name("property") if callee is not None else None
            if prop is not None and _node_text(prop, source) == "route" and not in_handler_pair:
                return None
            return kind
        break
    return None


def _call_references_handler(call_node: Node, name: str, source: bytes) -> bool:
    """True if `name` is passed as a callback identifier/property in `call_node`."""
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return False
    for arg in args_node.named_children:
        if arg.type == "identifier" and _node_text(arg, source) == name:
            return True
        if arg.type == "member_expression":
            prop = arg.child_by_field_name("property")
            if prop is not None and _node_text(prop, source) == name:
                return True
        if arg.type == "object":
            for pair in arg.named_children:
                if pair.type != "pair":
                    continue
                key = pair.child_by_field_name("key")
                val = pair.child_by_field_name("value")
                if (
                    key is not None
                    and val is not None
                    and _node_text(key, source)
                    in (
                        "handler",
                        "preHandler",
                    )
                ):
                    if val.type == "identifier" and _node_text(val, source) == name:
                        return True
                    if val.type == "member_expression":
                        prop = val.child_by_field_name("property")
                        if prop is not None and _node_text(prop, source) == name:
                            return True
    return False


def _walk_route_registrations(root: Node, name: str, source: bytes) -> EntrypointKind | None:
    """Search one syntax tree for route/CLI calls referencing `name` as a handler."""
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "call_expression":
            kind = _is_js_http_route_call(node, source)
            if kind is not None and _call_references_handler(node, name, source):
                return kind
        stack.extend(node.children)
    return None


def _is_exported_js_node(fn_node: Node) -> tuple[bool, bool]:
    """Return `(is_exported, is_default_export)` for a JS/TS function node."""
    cur: Node | None = fn_node.parent
    while cur is not None and cur.type in (
        "variable_declarator",
        "lexical_declaration",
        "variable_declaration",
    ):
        cur = cur.parent
    if cur is not None and cur.type == "export_statement":
        has_default = any(child.type == "default" for child in cur.children)
        return True, has_default
    if fn_node.parent is not None and fn_node.parent.type == "assignment_expression":
        left = fn_node.parent.child_by_field_name("left")
        if left is not None and left.type == "member_expression":
            return True, left.text == b"module.exports"
    return False, False


def _next_js_entrypoint(
    fn: FunctionDef, fn_node: Node, relative_path: str
) -> EntrypointKind | None:
    norm = relative_path.replace("\\", "/").lstrip("./")
    basename = norm.rsplit("/", 1)[-1]
    is_exported, is_default = _is_exported_js_node(fn_node)
    if not is_exported:
        return None
    if basename in _NEXT_APP_ROUTE_FILES and fn.name in _NEXT_HTTP_METHODS:
        return EntrypointKind.HTTP_HANDLER
    if "/pages/api/" in f"/{norm}" and (is_default or fn.name == "handler"):
        return EntrypointKind.HTTP_HANDLER
    if fn.name == "getServerSideProps":
        return EntrypointKind.HTTP_HANDLER
    return None


def _uses_process_argv(fn_node: Node, source: bytes) -> bool:
    stack = [fn_node]
    while stack:
        node = stack.pop()
        if node.type == "member_expression" and _node_text(node, source) == "process.argv":
            return True
        stack.extend(node.children)
    return False


def _is_go_http_route_call(call_node: Node, source: bytes) -> EntrypointKind | None:
    """Classify a Go `net/http`, `gorilla/mux`, `gin`, `chi`, or `echo` route call."""
    callee = call_node.child_by_field_name("function")
    if callee is None or callee.type != "selector_expression":
        return None
    field_node = callee.child_by_field_name("field")
    obj_node = callee.child_by_field_name("object")
    if field_node is None or obj_node is None:
        return None
    method = _node_text(field_node, source)
    if method in _GO_HTTP_ALWAYS_METHODS:
        return EntrypointKind.HTTP_HANDLER
    if method not in _GO_HTTP_UPPER_METHODS and method not in _GO_HTTP_LOWER_METHODS:
        return None

    obj_tail = _node_text(obj_node, source).rsplit(".", 1)[-1].lower()
    if obj_tail in _GO_HTTP_RECEIVER_NAMES:
        return EntrypointKind.HTTP_HANDLER

    args_node = call_node.child_by_field_name("arguments")
    if args_node is None or not args_node.named_children:
        return None
    first_arg = args_node.named_children[0]
    if first_arg.type in ("interpreted_string_literal", "raw_string_literal"):
        arg_text = _node_text(first_arg, source).strip('"`')
        if arg_text.startswith("/"):
            return EntrypointKind.HTTP_HANDLER
    return None


def _go_signature_entrypoint(fn_node: Node, source: bytes) -> EntrypointKind | None:
    """Detect Go HTTP handler signatures (`http.ResponseWriter`+`*http.Request`, `*gin.Context`)."""
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return None
    params_text = _node_text(params, source)
    if "http.ResponseWriter" in params_text and "http.Request" in params_text:
        return EntrypointKind.HTTP_HANDLER
    if any(ctx in params_text for ctx in ("gin.Context", "echo.Context", "fiber.Ctx")):
        return EntrypointKind.HTTP_HANDLER
    return None


def _go_call_references_handler(call_node: Node, name: str, source: bytes) -> bool:
    """True if `name` is passed as a handler argument in a Go route registration call."""
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return False
    for arg in args_node.named_children:
        if arg.type == "identifier" and _node_text(arg, source) == name:
            return True
        if arg.type == "selector_expression":
            field = arg.child_by_field_name("field")
            if field is not None and _node_text(field, source) == name:
                return True
        if arg.type == "call_expression" and _go_call_references_handler(arg, name, source):
            # e.g. http.Handle("/x", http.HandlerFunc(myHandler))
            return True
    return False


def _walk_go_route_registrations(root: Node, name: str, source: bytes) -> EntrypointKind | None:
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "call_expression":
            kind = _is_go_http_route_call(node, source)
            if kind is not None and _go_call_references_handler(node, name, source):
                return kind
        stack.extend(node.children)
    return None


def _go_uses_cli_args(fn_node: Node, source: bytes) -> bool:
    stack = [fn_node]
    while stack:
        node = stack.pop()
        if node.type == "selector_expression" and _node_text(node, source) in (
            "os.Args",
            "cobra.Command",
        ):
            return True
        stack.extend(node.children)
    return False


def _detect_go_entrypoint(
    fn: FunctionDef,
    fn_node: Node,
    root: Node,
    source: bytes,
    files: list[Path],
) -> EntrypointKind | None:
    if fn.name == "main" and fn_node.type == "function_declaration":
        return EntrypointKind.CLI_ARGUMENT
    if sig_kind := _go_signature_entrypoint(fn_node, source):
        return sig_kind
    if (
        fn_node.type == "func_literal"
        and fn_node.parent is not None
        and fn_node.parent.type == "argument_list"
        and fn_node.parent.parent is not None
        and fn_node.parent.parent.type == "call_expression"
        and (inline_kind := _is_go_http_route_call(fn_node.parent.parent, source)) is not None
    ):
        return inline_kind
    if _go_uses_cli_args(fn_node, source):
        return EntrypointKind.CLI_ARGUMENT

    if fn.name != "<anonymous>":
        if same_file := _walk_go_route_registrations(root, fn.name, source):
            return same_file
        for file_path in files:
            if queries.language_for_path(file_path) != "go":
                continue
            text = read_text_full(file_path)
            if text is None or fn.name not in text:
                continue
            other_src = text.encode("utf-8")
            other_root = queries.parse(other_src, "go")
            if hit := _walk_go_route_registrations(other_root, fn.name, other_src):
                return hit
    return None


def _java_annotation_name(deco: str) -> str:
    head = deco.lstrip("@").split("(", 1)[0].strip()
    return head.rsplit(".", 1)[-1]


def _java_enclosing_class_info(fn_node: Node, source: bytes) -> tuple[set[str], str | None]:
    cur: Node | None = fn_node.parent
    while cur is not None and cur.type != "class_declaration":
        cur = cur.parent
    if cur is None:
        return set(), None
    annotations: set[str] = set()
    superclass: str | None = None
    for child in cur.children:
        if child.type == "modifiers":
            for mod in child.children:
                if mod.type in ("marker_annotation", "annotation"):
                    annotations.add(_java_annotation_name(_node_text(mod, source)))
        elif child.type == "superclass":
            superclass = _node_text(child, source)
    return annotations, superclass


def _detect_java_entrypoint(
    fn: FunctionDef,
    fn_node: Node,
    source: bytes,
) -> EntrypointKind | None:
    for deco in fn.decorators:
        ann = _java_annotation_name(deco)
        if ann in _JAVA_HTTP_ANNOTATIONS:
            return EntrypointKind.HTTP_HANDLER
        if ann in _JAVA_QUEUE_ANNOTATIONS:
            return EntrypointKind.QUEUE_CONSUMER
        if ann in _JAVA_SCHEDULED_ANNOTATIONS:
            return EntrypointKind.SCHEDULED_JOB
        if ann in _JAVA_RPC_ANNOTATIONS:
            return EntrypointKind.RPC_HANDLER

    if fn.name == "main" and fn_node.type == "method_declaration":
        mods = next((c for c in fn_node.children if c.type == "modifiers"), None)
        params = fn_node.child_by_field_name("parameters")
        mods_text = _node_text(mods, source) if mods is not None else ""
        params_text = _node_text(params, source) if params is not None else ""
        if "public" in mods_text and "static" in mods_text and "String" in params_text:
            return EntrypointKind.CLI_ARGUMENT

    if fn.name in _JAVA_SERVLET_METHODS:
        class_anns, superclass = _java_enclosing_class_info(fn_node, source)
        params = fn_node.child_by_field_name("parameters")
        params_text = _node_text(params, source) if params is not None else ""
        if (
            "WebServlet" in class_anns
            or (superclass is not None and "HttpServlet" in superclass)
            or "HttpServletRequest" in params_text
        ):
            return EntrypointKind.HTTP_HANDLER
    return None


def _detect_entrypoint(
    fn: FunctionDef,
    root: Node,
    source: bytes,
    relative_path: str,
    language: LanguageName,
    files: list[Path],
) -> EntrypointKind | None:
    """Detect framework entrypoints for Python, JS/TS/TSX, Go, and Java."""
    if language == "python":
        return _entrypoint_kind(fn.decorators)

    fn_node = _function_ast_node(root, fn)
    if fn_node is None:
        return None

    if language == "go":
        return _detect_go_entrypoint(fn, fn_node, root, source, files)
    if language == "java":
        return _detect_java_entrypoint(fn, fn_node, source)

    if deco_kind := _entrypoint_kind(fn.decorators):
        return deco_kind
    if inline_kind := _inline_js_callback_entrypoint(fn_node, source):
        return inline_kind
    if next_kind := _next_js_entrypoint(fn, fn_node, relative_path):
        return next_kind
    if _uses_process_argv(fn_node, source):
        return EntrypointKind.CLI_ARGUMENT

    if fn.name != "<anonymous>":
        if same_file := _walk_route_registrations(root, fn.name, source):
            return same_file
        for file_path in files:
            file_lang = queries.language_for_path(file_path)
            if file_lang is None or file_lang in ("python", "go", "java"):
                continue
            text = read_text_full(file_path)
            if text is None or fn.name not in text:
                continue
            other_src = text.encode("utf-8")
            other_root = queries.parse(other_src, file_lang)
            if hit := _walk_route_registrations(other_root, fn.name, other_src):
                return hit
    return None


def _detect_module_entrypoint(
    root: Node, source: bytes, flagged_line: int, start_line: int, end_line: int
) -> EntrypointKind | None:
    """Detect JS/TS module-scope entrypoints (route/CLI calls or `process.argv`)."""
    stack = [root]
    while stack:
        node = stack.pop()
        node_start = node.start_point[0] + 1
        node_end = node.end_point[0] + 1
        if node_end < start_line or node_start > end_line:
            continue
        if (
            node.type == "call_expression"
            and node_start <= flagged_line <= node_end
            and (kind := _is_js_http_route_call(node, source)) is not None
        ):
            return kind
        if node.type == "member_expression" and _node_text(node, source) == "process.argv":
            return EntrypointKind.CLI_ARGUMENT
        stack.extend(node.children)
    return None


@dataclass(frozen=True)
class _CallerHit:
    path: str
    source: bytes
    root: Node
    fn: FunctionDef
    call_line: int
    language: LanguageName


def _find_callers(name: str, files: list[Path], repo_root: Path) -> list[_CallerHit]:
    """Every distinct function, across `files`, containing a call to `name`.

    Deterministic file and byte order, never a random sample — see D7 on why
    that matters for reproducibility across identical runs.
    """
    if name == "<anonymous>":
        return []
    hits: dict[tuple[str, int, int], _CallerHit] = {}
    for file_path in files:
        file_lang = queries.language_for_path(file_path)
        if file_lang is None:
            continue
        text = read_text_full(file_path)
        if text is None:
            continue
        source = text.encode("utf-8")
        root = queries.parse(source, file_lang)
        relative = file_path.relative_to(repo_root).as_posix()
        calls = [c for c in queries.iter_calls(root, source, file_lang) if c.name == name]
        for call in calls:
            enclosing = queries.enclosing_function(root, source, call.start_line, file_lang)
            if enclosing is None or enclosing.name == name:
                continue  # a call to itself (recursion) is not a distinct caller
            key = (relative, enclosing.start_byte, enclosing.end_byte)
            if key not in hits:
                hits[key] = _CallerHit(
                    path=relative,
                    source=source,
                    root=root,
                    fn=enclosing,
                    call_line=call.start_line,
                    language=file_lang,
                )
    return sorted(hits.values(), key=lambda h: (h.path, h.fn.start_byte))


def _walk_callers(
    ctx: _Ctx, target_name: str, files: list[Path], exclude_key: tuple[str, int, int]
) -> tuple[list[CallSite], CallerSearch, EntrypointKind | None, CodeSpan | None]:
    """The full D7 traversal: hop 1, refuse/truncate accounting, then hop 2.

    The span budget is scoped to this walk alone, not the whole bundle: it is
    reset to zero on entry so spans already spent on the enclosing function,
    callee definitions, or sanitizer resolution do not eat into "20 CodeSpans
    across the caller graph" before the caller graph has looked at anything.
    """
    ctx.spans_used = 0
    search = CallerSearch(hop_limit=HOP_LIMIT, span_budget=SPAN_BUDGET)
    call_sites: list[CallSite] = []
    entrypoint_kind: EntrypointKind | None = None
    entrypoint_span: CodeSpan | None = None

    hop1 = [
        h
        for h in _find_callers(target_name, files, ctx.repo_root)
        if (h.path, h.fn.start_byte, h.fn.end_byte) != exclude_key
    ]
    if len(hop1) > DIRECT_CALLER_REFUSE_THRESHOLD:
        search.refused = True
        search.direct_caller_count = len(hop1)
        ctx.reasons.add(CompletenessReason.CALLER_SEARCH_REFUSED)
        search.spans_used = ctx.spans_used
        return call_sites, search, entrypoint_kind, entrypoint_span

    frontier: list[tuple[_CallerHit, int]] = [(h, 1) for h in hop1]
    visited_keys = {exclude_key}
    index = 0
    while index < len(frontier):
        hit, hop = frontier[index]
        index += 1
        key = (hit.path, hit.fn.start_byte, hit.fn.end_byte)
        if key in visited_keys:
            continue
        visited_keys.add(key)

        if ctx.spans_used >= search.span_budget:
            search.truncated = True
            ctx.reasons.add(CompletenessReason.CALLER_SEARCH_TRUNCATED)
            remaining = [f for f, h in frontier[index - 1 :]]
            search.truncated_at.append(
                TruncatedCaller(
                    symbol=target_name,
                    path=hit.path,
                    callers_found=len(remaining) + 1,
                    callers_kept=0,
                )
            )
            break

        span = _make_span(ctx, hit.path, hit.source, hit.fn, hit.language)
        call_sites.append(CallSite(caller=span, call_line=hit.call_line, hops_from_finding=hop))

        found_kind = _detect_entrypoint(hit.fn, hit.root, hit.source, hit.path, hit.language, files)
        if found_kind is not None and entrypoint_kind is None:
            entrypoint_kind = found_kind
            entrypoint_span = span

        if hop < HOP_LIMIT and ctx.spans_used < search.span_budget:
            deeper = [
                h
                for h in _find_callers(hit.fn.name, files, ctx.repo_root)
                if (h.path, h.fn.start_byte, h.fn.end_byte) not in visited_keys
            ]
            frontier.extend((h, hop + 1) for h in deeper)

    search.spans_used = ctx.spans_used
    return call_sites, search, entrypoint_kind, entrypoint_span


def _is_trusted_js_sanitizer(call: CallExpr, imported_modules: set[str]) -> bool:
    """Recognize known-safe JS/TS sanitizers (`DOMPurify`, `escapeHtml`, `validator`, `zod`)."""
    q = call.qualified_name or call.name
    q_lower = q.lower()
    if q_lower == "dompurify.sanitize":
        return True
    if call.name == "sanitize" and bool(imported_modules & {"dompurify", "isomorphic-dompurify"}):
        return True
    if call.name in _JS_TRUSTED_BARE_SANITIZERS:
        return True
    if q.startswith("validator.") and call.name in _VALIDATOR_METHODS:
        return True
    if q == "z.parse" or (q.startswith("z.") and call.name in ("parse", "safeParse")):
        return True
    if "zod" in imported_modules:
        if call.name == "safeParse":
            return True
        if call.name == "parse" and q not in _NON_ZOD_PARSE_CALLEES:
            return True
    return False


def _is_trusted_go_sanitizer(call: CallExpr, imported_modules: set[str]) -> bool:
    """Recognize known-safe Go sanitizers (`html.EscapeString`, `url.QueryEscape`, etc.)."""
    q = call.qualified_name or call.name
    if q in _GO_TRUSTED_SANITIZERS:
        return True
    if "html" in imported_modules and call.name == "EscapeString":
        return True
    if "net/url" in imported_modules and call.name in ("QueryEscape", "PathEscape"):
        return True
    if "path/filepath" in imported_modules and call.name == "Clean":
        return True
    return "path" in imported_modules and q == "path.Clean"


def _is_trusted_java_sanitizer(call: CallExpr, imported_modules: set[str]) -> bool:
    """Recognize known-safe Java sanitizers (ESAPI, Encode, StringEscapeUtils, JDBC)."""
    q = call.qualified_name or call.name
    if q.startswith("ESAPI.") or (
        "ESAPI.encoder()." in q and call.name.startswith(("encodeFor", "canonicalize"))
    ):
        return True
    if any(m.startswith("org.owasp.esapi") for m in imported_modules) and call.name.startswith(
        "encodeFor"
    ):
        return True
    if q.startswith(("Encode.for", "org.owasp.encoder.Encode.for")):
        return True
    if "org.owasp.encoder.Encode" in imported_modules and call.name.startswith("for"):
        return True
    if (
        q.startswith("StringEscapeUtils.")
        or any(m.endswith(".StringEscapeUtils") for m in imported_modules)
    ) and call.name.startswith("escape"):
        return True
    return call.name in ("prepareStatement", "PreparedStatement") or q.startswith(
        "PreparedStatement."
    )


def _check_sanitizers(
    ctx: _Ctx,
    callees: list[CallExpr],
    files: list[Path],
    path: str,
    language: LanguageName,
    imported_modules: set[str],
) -> list[SanitizerCall]:
    """Best-effort: a call named like a sanitizer, confirmed only if resolved.

    `confirmed=True` only for a fixed, small set of well-known trusted
    functions/libraries, or a project-defined function whose body was actually
    read. A name that merely looks like a sanitizer — matched by neither path —
    stays `confirmed=False`: visible, not trusted.
    """
    sanitizers = []
    for call in callees:
        location = FileLineRef(path=path, line=call.start_line)
        if language == "python":
            if call.name in _PYTHON_TRUSTED_SANITIZER_NAMES:
                sanitizers.append(SanitizerCall(name=call.name, location=location, confirmed=True))
                continue
        elif language == "go":
            if _is_trusted_go_sanitizer(call, imported_modules):
                sanitizers.append(
                    SanitizerCall(
                        name=call.qualified_name or call.name,
                        location=location,
                        confirmed=True,
                    )
                )
                continue
        elif language == "java":
            if _is_trusted_java_sanitizer(call, imported_modules):
                sanitizers.append(
                    SanitizerCall(
                        name=call.qualified_name or call.name,
                        location=location,
                        confirmed=True,
                    )
                )
                continue
        else:
            if _is_trusted_js_sanitizer(call, imported_modules):
                sanitizers.append(
                    SanitizerCall(
                        name=call.qualified_name or call.name,
                        location=location,
                        confirmed=True,
                    )
                )
                continue

        resolved = _resolve_definition(ctx, call.name, files)
        if resolved is not None:
            sanitizers.append(
                SanitizerCall(
                    name=call.name, location=location, definition=resolved, confirmed=True
                )
            )
        elif language in ("javascript", "typescript", "tsx") and call.name == "safeParse":
            sanitizers.append(
                SanitizerCall(
                    name=call.qualified_name or call.name,
                    location=location,
                    confirmed=False,
                )
            )
    return sanitizers


def _resolve_definition(ctx: _Ctx, name: str, files: list[Path]) -> CodeSpan | None:
    """The first project-defined function named `name`, if any file defines one."""
    for file_path in files:
        file_lang = queries.language_for_path(file_path)
        if file_lang is None:
            continue
        text = read_text_full(file_path)
        if text is None:
            continue
        source = text.encode("utf-8")
        root = queries.parse(source, file_lang)
        for fn in queries.iter_functions(root, source, file_lang):
            if fn.name == name:
                relative = file_path.relative_to(ctx.repo_root).as_posix()
                return _make_span(ctx, relative, source, fn, file_lang)
    return None


def _build_module_scope_bundle(
    ctx: _Ctx,
    *,
    finding: FindingRef,
    flagged: FileLineRef,
    file_class: FileClass,
    imports: list[str],
    imported_modules: set[str],
    root: Node,
    source: bytes,
    module_span: CodeSpan,
    language: LanguageName,
) -> ContextBundle:
    """Assemble a ContextBundle for a JS/TS/TSX finding at module scope."""
    callees = [
        c
        for c in queries.iter_calls(root, source, language)
        if module_span.start_line <= c.start_line <= module_span.end_line
    ]
    if any(c.name in queries.dynamic_call_names(language) for c in callees):
        ctx.reasons.add(CompletenessReason.DYNAMIC_DISPATCH)

    files = _project_files(ctx.repo_root, language)
    called_definitions = [
        defn
        for callee_name in dict.fromkeys(c.name for c in callees)
        if (defn := _resolve_definition(ctx, callee_name, files)) is not None
    ]
    sanitizers = _check_sanitizers(ctx, callees, files, flagged.path, language, imported_modules)
    entry_kind = _detect_module_entrypoint(
        root, source, flagged.line, module_span.start_line, module_span.end_line
    )
    externally_reachable = True if entry_kind is not None else None
    reachability = Reachability(
        entrypoint_kind=entry_kind or EntrypointKind.UNKNOWN,
        entrypoint=module_span if entry_kind is not None else None,
        path_from_entrypoint=[],
        externally_reachable=externally_reachable,
        notes=["module-scope finding outside any enclosing function"],
    )
    reasons = set(ctx.reasons)
    return ContextBundle(
        correlation_id=finding.correlation_id,
        rule_id=finding.rule_id or "",
        message="",
        flagged=flagged,
        enclosing_function=module_span,
        callers=[],
        caller_search=CallerSearch(hop_limit=HOP_LIMIT, span_budget=SPAN_BUDGET),
        called_definitions=called_definitions,
        file_class=file_class,
        imports=imports,
        sanitizers=sanitizers,
        reachability=reachability,
        redactions=ctx.redactions,
        completeness=completeness_from(reasons, externally_reachable=externally_reachable),
        completeness_reasons=sorted(reasons),
    )


def build_context_bundle(finding: FindingRef, repo_root: Path) -> ContextBundle:
    """Assemble a `ContextBundle` for one finding. Never raises on bad input.

    A finding whose file cannot be safely resolved or read still produces a
    bundle — `INSUFFICIENT`, with the reason recorded — because a missing
    bundle is indistinguishable from one nobody built yet, and this must be
    distinguishable from that.
    """
    ctx = _Ctx(repo_root=repo_root, reasons=set(), redactions=[])
    flagged = FileLineRef(path=finding.uri or "", line=finding.start_line or 1)

    base_kwargs: dict[str, object] = {
        "correlation_id": finding.correlation_id,
        "rule_id": finding.rule_id or "",
        "message": "",
        "flagged": flagged,
        "caller_search": CallerSearch(hop_limit=HOP_LIMIT, span_budget=SPAN_BUDGET),
    }

    if not finding.uri:
        ctx.reasons.add(CompletenessReason.ENCLOSING_FUNCTION_UNRESOLVED)
        return ContextBundle(
            **base_kwargs,
            completeness=completeness_from(ctx.reasons, externally_reachable=None),
            completeness_reasons=sorted(ctx.reasons),
        )

    try:
        real_path = resolve(repo_root, finding.uri)
    except UnsafePathError:
        ctx.reasons.add(CompletenessReason.PATH_TRAVERSAL_REFUSED)
        ctx.reasons.add(CompletenessReason.ENCLOSING_FUNCTION_UNRESOLVED)
        return ContextBundle(
            **base_kwargs,
            completeness=completeness_from(ctx.reasons, externally_reachable=None),
            completeness_reasons=sorted(ctx.reasons),
        )

    file_class = classify(finding.uri, repo_root).file_class
    text = read_text_full(real_path)
    if text is None:
        ctx.reasons.add(CompletenessReason.FILE_UNREADABLE)
        ctx.reasons.add(CompletenessReason.ENCLOSING_FUNCTION_UNRESOLVED)
        return ContextBundle(
            **base_kwargs,
            file_class=file_class,
            completeness=completeness_from(ctx.reasons, externally_reachable=None),
            completeness_reasons=sorted(ctx.reasons),
        )

    language = queries.language_for_path(finding.uri)
    if language is None:
        ctx.reasons.add(CompletenessReason.ENCLOSING_FUNCTION_UNRESOLVED)
        return ContextBundle(
            **base_kwargs,
            file_class=file_class,
            completeness=completeness_from(ctx.reasons, externally_reachable=None),
            completeness_reasons=sorted(ctx.reasons),
        )

    source = text.encode("utf-8")
    root = queries.parse(source, language)
    relative_path = finding.uri
    parsed_imports = queries.iter_imports(root, source, language)
    imports = [i.text for i in parsed_imports]
    imported_modules = {i.module for i in parsed_imports if i.module}

    enclosing_fn = queries.enclosing_function(root, source, flagged.line, language)
    if enclosing_fn is None:
        module_span = (
            _make_module_span(ctx, relative_path, text, flagged.line, language)
            if language in ("javascript", "typescript", "tsx")
            else None
        )
        if module_span is not None:
            return _build_module_scope_bundle(
                ctx,
                finding=finding,
                flagged=flagged,
                file_class=file_class,
                imports=imports,
                imported_modules=imported_modules,
                root=root,
                source=source,
                module_span=module_span,
                language=language,
            )
        ctx.reasons.add(CompletenessReason.ENCLOSING_FUNCTION_UNRESOLVED)
        return ContextBundle(
            **base_kwargs,
            file_class=file_class,
            imports=imports,
            completeness=completeness_from(ctx.reasons, externally_reachable=None),
            completeness_reasons=sorted(ctx.reasons),
        )

    enclosing_span = _make_span(ctx, relative_path, source, enclosing_fn, language)

    body_node = root.descendant_for_byte_range(enclosing_fn.body_start_byte, enclosing_fn.end_byte)
    callees = queries.iter_calls(body_node, source, language) if body_node is not None else []
    if any(c.name in queries.dynamic_call_names(language) for c in callees):
        ctx.reasons.add(CompletenessReason.DYNAMIC_DISPATCH)

    files = _project_files(repo_root, language)

    called_definitions: list[CodeSpan] = []
    for callee_name in dict.fromkeys(c.name for c in callees):  # de-duplicated, order preserved
        defn = _resolve_definition(ctx, callee_name, files)
        if defn is not None:
            called_definitions.append(defn)

    sanitizers = _check_sanitizers(ctx, callees, files, relative_path, language, imported_modules)

    exclude_key = (relative_path, enclosing_fn.start_byte, enclosing_fn.end_byte)
    call_sites, caller_search, entry_kind, entry_span = _walk_callers(
        ctx, enclosing_fn.name, files, exclude_key
    )

    if entry_kind is None:
        entry_kind = _detect_entrypoint(enclosing_fn, root, source, relative_path, language, files)
        if entry_kind is not None:
            entry_span = enclosing_span

    # True when an entrypoint was found on the path; otherwise None, never False.
    # A function with zero callers found in the scanned project might still be
    # imported and called from outside that scan entirely, so absence of a caller
    # cannot be turned into proof of unreachability - only a positive entrypoint
    # match can be a positive answer here.
    externally_reachable = True if entry_kind is not None else None

    reachability = Reachability(
        entrypoint_kind=entry_kind or EntrypointKind.UNKNOWN,
        entrypoint=entry_span,
        path_from_entrypoint=list(reversed(call_sites)) if entry_kind is not None else [],
        externally_reachable=externally_reachable,
        notes=(
            ["reached the direct-caller refuse threshold; entrypoint search did not run further"]
            if caller_search.refused
            else []
        ),
    )

    reasons = set(ctx.reasons)
    completeness = completeness_from(reasons, externally_reachable=externally_reachable)

    return ContextBundle(
        correlation_id=finding.correlation_id,
        rule_id=finding.rule_id or "",
        message="",
        flagged=flagged,
        enclosing_function=enclosing_span,
        callers=call_sites,
        caller_search=caller_search,
        called_definitions=called_definitions,
        file_class=file_class,
        imports=imports,
        sanitizers=sanitizers,
        reachability=reachability,
        redactions=ctx.redactions,
        completeness=completeness,
        completeness_reasons=sorted(reasons),
    )
