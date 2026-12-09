"""Compiled tree-sitter queries for supported languages, and plain extraction over them.

Everything here returns plain dataclasses, not `ContextBundle` types. Query
results are a parsing concern; deciding what they mean for a finding —
completeness, redaction, reachability — is `builder.py`'s job. Keeping the
line means a fixture test here can assert exact spans without dragging in the
rest of the bundle.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cache, lru_cache
from importlib import resources
from pathlib import Path
from typing import Literal

import tree_sitter_go as tsgo
import tree_sitter_java as tsjava
import tree_sitter_javascript as tsjs
import tree_sitter_python as tsp
import tree_sitter_typescript as tsts
from tree_sitter import Language, Node, Parser, Query, QueryCursor

LanguageName = Literal["python", "javascript", "typescript", "tsx", "go", "java"]

EXTENSION_LANGUAGE: dict[str, LanguageName] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".java": "java",
}

#: Names that mean "the real callee cannot be determined from the AST alone."
#: A call to one of these on the path to a flagged sink is decision D6's
#: DYNAMIC_DISPATCH trigger.
PYTHON_DYNAMIC_CALL_NAMES = frozenset({"getattr", "setattr", "eval", "exec", "__import__"})
JS_DYNAMIC_CALL_NAMES = frozenset({"eval", "Function"})
GO_DYNAMIC_CALL_NAMES = frozenset({"MethodByName", "CallSlice"})
JAVA_DYNAMIC_CALL_NAMES = frozenset(
    {"forName", "getMethod", "getDeclaredMethod", "newInstance", "loadClass", "eval"}
)
DYNAMIC_CALL_NAMES = PYTHON_DYNAMIC_CALL_NAMES

DYNAMIC_CALL_NAMES_BY_LANGUAGE: dict[LanguageName, frozenset[str]] = {
    "python": PYTHON_DYNAMIC_CALL_NAMES,
    "javascript": JS_DYNAMIC_CALL_NAMES,
    "typescript": JS_DYNAMIC_CALL_NAMES,
    "tsx": JS_DYNAMIC_CALL_NAMES,
    "go": GO_DYNAMIC_CALL_NAMES,
    "java": JAVA_DYNAMIC_CALL_NAMES,
}

#: Not a Python package — a plain resource subdirectory under sift.context, so
#: adding a new .scm file needs no __init__.py. TSX shares the typescript .scm
#: queries, compiled against `language_tsx()`.
_QUERY_DIR_BY_LANGUAGE: dict[LanguageName, tuple[str, ...]] = {
    "python": ("tree_sitter_queries", "python"),
    "javascript": ("tree_sitter_queries", "javascript"),
    "typescript": ("tree_sitter_queries", "typescript"),
    "tsx": ("tree_sitter_queries", "typescript"),
    "go": ("tree_sitter_queries", "go"),
    "java": ("tree_sitter_queries", "java"),
}

_ANONYMOUS_FUNCTION = "<anonymous>"

_IMPORT_FROM_RE = re.compile(
    r"""^\s*import\s+(?:type\s+)?(?P<clause>.+?)\s+from\s+['"](?P<mod>[^'"]+)['"]\s*;?\s*$""",
    re.DOTALL,
)
_IMPORT_SIDE_EFFECT_RE = re.compile(
    r"""^\s*import\s+['"](?P<mod>[^'"]+)['"]\s*;?\s*$""",
)
_IMPORT_REQUIRE_RE = re.compile(
    r"""require\(\s*['"](?P<mod>[^'"]+)['"]\s*\)""",
)
_DESTRUCTURED_LHS_RE = re.compile(r"""\{(?P<body>[^}]*)\}""")
_GO_IMPORT_SPEC_RE = re.compile(
    r"""^(?:(?P<alias>[A-Za-z_][A-Za-z0-9_]*|\.)\s+)?["`](?P<mod>[^"`]+)["`]$"""
)
_JAVA_IMPORT_RE = re.compile(
    r"""^import\s+(?P<static>static\s+)?(?P<target>[A-Za-z_][A-Za-z0-9_.]*(?:\.\*)?)\s*;$"""
)


def language_for_path(path: str | Path) -> LanguageName | None:
    """Return the supported tree-sitter language for `path`, or None if unsupported."""
    return EXTENSION_LANGUAGE.get(Path(path).suffix.lower())


def dynamic_call_names(language: LanguageName = "python") -> frozenset[str]:
    """Return the dynamic-dispatch call names for `language`."""
    return DYNAMIC_CALL_NAMES_BY_LANGUAGE[language]


@lru_cache(maxsize=1)
def python_language() -> Language:
    return Language(tsp.language())


@lru_cache(maxsize=1)
def python_parser() -> Parser:
    return Parser(python_language())


@lru_cache(maxsize=8)
def tree_sitter_language(language: LanguageName = "python") -> Language:
    """Return the compiled tree-sitter Language object for `language`."""
    if language == "python":
        return python_language()
    if language == "javascript":
        return Language(tsjs.language())
    if language == "typescript":
        return Language(tsts.language_typescript())
    if language == "go":
        return Language(tsgo.language())
    if language == "java":
        return Language(tsjava.language())
    return Language(tsts.language_tsx())


@lru_cache(maxsize=8)
def parser_for(language: LanguageName = "python") -> Parser:
    """Return a cached tree-sitter Parser for `language`."""
    if language == "python":
        return python_parser()
    return Parser(tree_sitter_language(language))


@cache
def _compiled(name: str, language: LanguageName = "python") -> Query:
    base = resources.files("sift.context")
    for segment in _QUERY_DIR_BY_LANGUAGE[language]:
        base = base / segment
    text = (base / f"{name}.scm").read_text(encoding="utf-8")
    return Query(tree_sitter_language(language), text)


def parse(source: bytes, language: LanguageName = "python") -> Node:
    """Parse source in `language`. Returns the root node of the syntax tree."""
    return parser_for(language).parse(source).root_node


def _one(captures: dict[str, list[Node]], key: str) -> Node | None:
    """The first node captured under `key`, or None. Typed so a missing key
    and an empty list both narrow the same way instead of confusing mypy."""
    nodes = captures.get(key)
    return nodes[0] if nodes else None


@dataclass(frozen=True)
class FunctionDef:
    """One function, method, or arrow definition, decorated or not."""

    name: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    body_start_byte: int
    decorators: tuple[str, ...] = ()

    @property
    def is_decorated(self) -> bool:
        return bool(self.decorators)


@dataclass(frozen=True)
class CallExpr:
    """One call or constructor expression, named where the AST makes that possible."""

    name: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    qualified_name: str | None = None


@dataclass(frozen=True)
class ImportStmt:
    """One import or require statement. `module` and `names` are best-effort, from text."""

    text: str
    start_line: int
    module: str | None
    names: tuple[str, ...] = field(default_factory=tuple)


def _line(node: Node) -> tuple[int, int]:
    """1-indexed [start_line, end_line], matching FileLineRef/CodeSpan convention."""
    return node.start_point[0] + 1, node.end_point[0] + 1


def _collect_ts_method_decorators(def_node: Node) -> list[Node]:
    """Preceding sibling `(decorator)` nodes for a TS/TSX `method_definition`."""
    if def_node.type != "method_definition":
        return []
    preceding: list[Node] = []
    sib = def_node.prev_named_sibling
    while sib is not None and sib.type == "decorator":
        preceding.append(sib)
        sib = sib.prev_named_sibling
    preceding.reverse()
    return preceding


def _collect_java_annotations(def_node: Node) -> list[Node]:
    """Annotation nodes inside the `modifiers` child of a Java method or constructor."""
    if def_node.type not in (
        "method_declaration",
        "constructor_declaration",
        "compact_constructor_declaration",
    ):
        return []
    annotations: list[Node] = []
    for child in def_node.children:
        if child.type == "modifiers":
            for mod in child.children:
                if mod.type in ("marker_annotation", "annotation"):
                    annotations.append(mod)
    return annotations


def iter_functions(
    root: Node, source: bytes, language: LanguageName = "python"
) -> list[FunctionDef]:
    """Every function definition, decorators attached where present.

    Deduplicates double-matches by `@def` node byte range:
    - Python: decorated functions match both `decorated_definition` and bare
      `function_definition`; the decorated match wins.
    - JS/TS/TSX: named assignments (`variable_declarator`, `pair`,
      `assignment_expression`, named `function_expression`) match alongside the
      anonymous fallback pattern; the named match wins.
    """
    cursor = QueryCursor(_compiled("function_bounds", language))
    by_span: dict[tuple[int, int], FunctionDef] = {}

    for pattern_index, captures in cursor.matches(root):
        def_node = _one(captures, "def")
        if def_node is None:
            continue
        span = (def_node.start_byte, def_node.end_byte)
        if (
            language == "python"
            and pattern_index == 0
            and span in by_span
            and by_span[span].is_decorated
        ):
            continue  # already recorded via an earlier decorated match

        name_node = _one(captures, "name")
        body_node = _one(captures, "body")
        if body_node is None:
            continue
        if language == "python" and name_node is None:
            continue

        name = (
            source[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace")
            if name_node is not None
            else _ANONYMOUS_FUNCTION
        )

        deco_nodes = list(captures.get("deco", []))
        if not deco_nodes and language in ("typescript", "tsx"):
            deco_nodes = _collect_ts_method_decorators(def_node)
        elif not deco_nodes and language == "java":
            deco_nodes = _collect_java_annotations(def_node)
        decorators = tuple(
            source[d.start_byte : d.end_byte].decode("utf-8", errors="replace") for d in deco_nodes
        )

        existing = by_span.get(span)
        if existing is not None:
            if existing.is_decorated and not decorators:
                continue  # keep the decorated version already stored
            if existing.name != _ANONYMOUS_FUNCTION and name == _ANONYMOUS_FUNCTION:
                continue  # keep the named match over an anonymous fallback
            if existing.name != _ANONYMOUS_FUNCTION and name != _ANONYMOUS_FUNCTION:
                continue  # keep the first named match (e.g. variable binding)

        # Decorators or binding wrappers (e.g. `handler = (...) => ...`) carry
        # security-relevant context, so include them in the function's span.
        wrapper_node = _one(captures, "wrapper")
        decorated_node = _one(captures, "decorated") if decorators else None
        start_node = wrapper_node or decorated_node or def_node
        start_byte = start_node.start_byte
        start_line = start_node.start_point[0] + 1
        if deco_nodes and deco_nodes[0].start_byte < start_byte:
            start_byte = deco_nodes[0].start_byte
            start_line = deco_nodes[0].start_point[0] + 1
        end_line = def_node.end_point[0] + 1

        by_span[span] = FunctionDef(
            name=name,
            start_line=start_line,
            end_line=end_line,
            start_byte=start_byte,
            end_byte=def_node.end_byte,
            body_start_byte=body_node.start_byte,
            decorators=decorators,
        )
    return sorted(by_span.values(), key=lambda f: f.start_byte)


def iter_calls(node: Node, source: bytes, language: LanguageName = "python") -> list[CallExpr]:
    """Every call (or `new`) expression within `node`, named where the AST allows it.

    `node` can be a whole file's root or a single function's body — the query
    is the same either way, so callee extraction (within a function) and
    caller search (across a file) share one implementation.
    """
    cursor = QueryCursor(_compiled("calls", language))
    calls = []
    for _, captures in cursor.matches(node):
        call_node = _one(captures, "call")
        name_node = _one(captures, "name")
        if call_node is None or name_node is None:
            continue
        name_text = source[name_node.start_byte : name_node.end_byte].decode(
            "utf-8", errors="replace"
        )
        if language == "java":
            if call_node.type == "method_invocation":
                obj_node = call_node.child_by_field_name("object")
                if obj_node is not None:
                    obj_text = source[obj_node.start_byte : obj_node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    qualified_name: str | None = f"{obj_text}.{name_text}"
                else:
                    qualified_name = name_text
            elif call_node.type == "object_creation_expression":
                type_node = call_node.child_by_field_name("type")
                qualified_name = (
                    source[type_node.start_byte : type_node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    if type_node is not None
                    else name_text
                )
            else:
                qualified_name = name_text
        else:
            callee_node = call_node.child_by_field_name(
                "function"
            ) or call_node.child_by_field_name("constructor")
            qualified_name = (
                source[callee_node.start_byte : callee_node.end_byte].decode(
                    "utf-8", errors="replace"
                )
                if callee_node is not None
                else None
            )
        start_line, end_line = _line(call_node)
        calls.append(
            CallExpr(
                name=name_text,
                start_line=start_line,
                end_line=end_line,
                start_byte=call_node.start_byte,
                end_byte=call_node.end_byte,
                qualified_name=qualified_name,
            )
        )
    return calls


def _parse_python_import_text(text: str) -> tuple[str | None, tuple[str, ...]]:
    """Best-effort module + imported names from a Python import statement's own text.

    Text-based rather than a query capture per D2-style token extraction,
    because `import a.b.c as d` and `from a.b import c, d as e` need different
    shapes and forcing one capture name to cover both would blur which form
    produced it (see the comment in imports.scm).
    """
    stripped = text.strip()
    if stripped.startswith("from "):
        rest = stripped[len("from ") :]
        module, _, names_part = rest.partition(" import ")
        names = tuple(
            n.strip().split(" as ")[0].strip() for n in names_part.split(",") if n.strip()
        )
        return module.strip() or None, names
    if stripped.startswith("import "):
        rest = stripped[len("import ") :]
        first = rest.split(",")[0].strip()
        module = first.split(" as ")[0].strip()
        return module or None, ()
    return None, ()


def _parse_js_import_text(text: str) -> tuple[str | None, tuple[str, ...]]:
    """Best-effort module + imported names from an ES import or CommonJS require."""
    stripped = text.strip()
    if req_match := _IMPORT_REQUIRE_RE.search(stripped):
        module = req_match.group("mod")
        lhs = stripped.split("=", 1)[0] if "=" in stripped else ""
        if destruct := _DESTRUCTURED_LHS_RE.search(lhs):
            names = tuple(
                part.split(":", 1)[0].strip()
                for part in destruct.group("body").split(",")
                if part.strip()
            )
            return module, names
        return module, ()

    if side_effect := _IMPORT_SIDE_EFFECT_RE.match(stripped):
        return side_effect.group("mod"), ()

    if es_match := _IMPORT_FROM_RE.match(stripped):
        module = es_match.group("mod")
        clause = es_match.group("clause").strip()
        names_list: list[str] = []
        if "{" in clause and "}" in clause:
            before, rest = clause.split("{", 1)
            default_part = before.strip().rstrip(",").strip()
            if default_part and not default_part.startswith("*"):
                names_list.append(default_part)
            inside = rest.rsplit("}", 1)[0]
            for item in inside.split(","):
                token = item.strip()
                if not token:
                    continue
                if token.startswith("type "):
                    token = token[len("type ") :].strip()
                ident = token.split(" as ")[0].strip()
                if ident:
                    names_list.append(ident)
        elif not clause.startswith("*"):
            names_list.append(clause)
        return module, tuple(names_list)

    return None, ()


def _parse_go_import_text(text: str) -> tuple[str | None, tuple[str, ...]]:
    """Best-effort module + alias from a Go `import_spec` node's text."""
    stripped = text.strip()
    if match := _GO_IMPORT_SPEC_RE.match(stripped):
        alias = match.group("alias")
        module = match.group("mod")
        names = (alias,) if alias and alias not in ("_", ".") else ()
        return module, names
    return None, ()


def _parse_java_import_text(text: str) -> tuple[str | None, tuple[str, ...]]:
    """Best-effort module + imported symbol from a Java `import_declaration`."""
    stripped = text.strip()
    if match := _JAVA_IMPORT_RE.match(stripped):
        target = match.group("target")
        if target.endswith(".*"):
            return target[:-2], ("*",)
        if match.group("static"):
            cls, _, member = target.rpartition(".")
            return (cls or target), (member,) if member else ()
        _, _, cls_name = target.rpartition(".")
        return target, (cls_name,) if cls_name else ()
    return None, ()


def _parse_import_text(
    text: str, language: LanguageName = "python"
) -> tuple[str | None, tuple[str, ...]]:
    if language == "python":
        return _parse_python_import_text(text)
    if language == "go":
        return _parse_go_import_text(text)
    if language == "java":
        return _parse_java_import_text(text)
    return _parse_js_import_text(text)


def iter_imports(root: Node, source: bytes, language: LanguageName = "python") -> list[ImportStmt]:
    cursor = QueryCursor(_compiled("imports", language))
    imports = []
    for _, captures in cursor.matches(root):
        stmt_node = _one(captures, "import")
        if stmt_node is None:
            continue
        text = source[stmt_node.start_byte : stmt_node.end_byte].decode("utf-8", errors="replace")
        module, names = _parse_import_text(text, language=language)
        start_line, _ = _line(stmt_node)
        imports.append(ImportStmt(text=text, start_line=start_line, module=module, names=names))
    return sorted(imports, key=lambda i: i.start_line)


def enclosing_function(
    root: Node, source: bytes, line: int, language: LanguageName = "python"
) -> FunctionDef | None:
    """The innermost function definition whose span contains `line`.

    "Innermost" rather than "first match" is what makes nested functions
    resolve to the nested one, not the module-level wrapper around it.
    """
    candidates = [
        f for f in iter_functions(root, source, language) if f.start_line <= line <= f.end_line
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda f: (f.end_line - f.start_line, f.end_byte - f.start_byte))


def query_source_path(query_name: str, language: LanguageName = "python") -> Path:
    """Where a compiled query's .scm file lives, for a fixture test to load it."""
    base = resources.files("sift.context")
    for segment in _QUERY_DIR_BY_LANGUAGE[language]:
        base = base / segment
    return Path(str(base / f"{query_name}.scm"))
