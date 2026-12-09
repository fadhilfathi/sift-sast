"""Fixture tests for JavaScript, TypeScript, and TSX tree-sitter queries."""

from __future__ import annotations

from pathlib import Path

from sift.context.queries import (
    DYNAMIC_CALL_NAMES,
    JS_DYNAMIC_CALL_NAMES,
    LanguageName,
    dynamic_call_names,
    enclosing_function,
    iter_calls,
    iter_functions,
    iter_imports,
    language_for_path,
    parse,
    query_source_path,
)

JS_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "javascript"
TS_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "typescript"


def _load(directory: Path, name: str) -> bytes:
    return (directory / name).read_bytes()


# ---------------------------------------------------------- dispatch & packaging


def test_every_js_ts_query_file_exists_on_disk() -> None:
    languages: tuple[LanguageName, ...] = ("javascript", "typescript", "tsx")
    for lang in languages:
        for name in ("function_bounds", "calls", "imports"):
            assert query_source_path(name, lang).is_file(), f"{lang}/{name}.scm"


def test_language_for_path_maps_all_supported_extensions() -> None:
    assert language_for_path("a.py") == "python"
    assert language_for_path("a.pyi") == "python"
    assert language_for_path("a.js") == "javascript"
    assert language_for_path("a.jsx") == "javascript"
    assert language_for_path("a.mjs") == "javascript"
    assert language_for_path("a.cjs") == "javascript"
    assert language_for_path("a.ts") == "typescript"
    assert language_for_path("a.mts") == "typescript"
    assert language_for_path("a.cts") == "typescript"
    assert language_for_path("a.tsx") == "tsx"
    assert language_for_path("a.go") == "go"
    assert language_for_path("a.java") == "java"
    assert language_for_path("a.rs") is None
    assert language_for_path("template.html") is None


# ----------------------------------------------------- javascript: function_bounds


def test_js_function_bounds_exact_spans() -> None:
    source = _load(JS_FIXTURES, "function_bounds.js")
    functions = iter_functions(parse(source, "javascript"), source, "javascript")
    by_name = {f.name: f for f in functions if f.name != "<anonymous>"}

    assert set(by_name) == {
        "plain",
        "asyncFn",
        "genFn",
        "arrowConcise",
        "arrowBlock",
        "exprFn",
        "method",
        "outer",
        "inner",
    }

    assert by_name["plain"].start_line == 3
    assert by_name["plain"].end_line == 5
    assert by_name["asyncFn"].start_line == 7
    assert by_name["asyncFn"].end_line == 9
    assert by_name["genFn"].start_line == 11
    assert by_name["genFn"].end_line == 13
    assert by_name["arrowConcise"].start_line == 15
    assert by_name["arrowConcise"].end_line == 15
    assert by_name["arrowBlock"].start_line == 17
    assert by_name["arrowBlock"].end_line == 19
    assert by_name["exprFn"].start_line == 21
    assert by_name["exprFn"].end_line == 23
    assert by_name["method"].start_line == 26
    assert by_name["method"].end_line == 29
    assert by_name["method"].decorators == ('@Get("/w")',)


def test_js_enclosing_function_picks_innermost_and_inline_callback() -> None:
    source = _load(JS_FIXTURES, "function_bounds.js")
    root = parse(source, "javascript")
    assert enclosing_function(root, source, 1, "javascript") is None

    inner = enclosing_function(root, source, 34, "javascript")
    assert inner is not None
    assert inner.name == "inner"

    inline = enclosing_function(root, source, 40, "javascript")
    assert inline is not None
    assert inline.name == "<anonymous>"
    assert inline.start_line == 39
    assert inline.end_line == 41


# ----------------------------------------------------------- javascript: calls


def test_js_calls_and_dynamic_dispatch() -> None:
    source = _load(JS_FIXTURES, "calls_and_dispatch.js")
    root = parse(source, "javascript")
    fns = {f.name: f for f in iter_functions(root, source, "javascript")}

    static_body = root.descendant_for_byte_range(
        fns["staticCalls"].body_start_byte, fns["staticCalls"].end_byte
    )
    assert static_body is not None
    static_calls = iter_calls(static_body, source, "javascript")
    assert [c.name for c in static_calls] == ["exec", "String"]
    assert static_calls[0].qualified_name == "cp.exec"
    assert not ({c.name for c in static_calls} & dynamic_call_names("javascript"))

    eval_body = root.descendant_for_byte_range(
        fns["dynamicEval"].body_start_byte, fns["dynamicEval"].end_byte
    )
    assert eval_body is not None
    eval_names = {c.name for c in iter_calls(eval_body, source, "javascript")}
    assert eval_names & JS_DYNAMIC_CALL_NAMES == {"eval"}

    fn_body = root.descendant_for_byte_range(
        fns["dynamicFunction"].body_start_byte, fns["dynamicFunction"].end_byte
    )
    assert fn_body is not None
    fn_names = {c.name for c in iter_calls(fn_body, source, "javascript")}
    assert fn_names & JS_DYNAMIC_CALL_NAMES == {"Function"}

    uncap_body = root.descendant_for_byte_range(
        fns["uncapturableTarget"].body_start_byte, fns["uncapturableTarget"].end_byte
    )
    assert uncap_body is not None
    assert [c.name for c in iter_calls(uncap_body, source, "javascript")] == ["factory"]
    assert "exec" in DYNAMIC_CALL_NAMES  # Python set unchanged


# --------------------------------------------------------- javascript: imports


def test_js_imports_es_and_cjs() -> None:
    source = _load(JS_FIXTURES, "imports_mixed.js")
    imports = iter_imports(parse(source, "javascript"), source, "javascript")
    by_text = {i.text: i for i in imports}

    assert by_text['import express from "express";'].module == "express"
    assert by_text['import express from "express";'].names == ("express",)
    assert (
        by_text['import { readFile, writeFile as wf } from "node:fs/promises";'].module
        == "node:fs/promises"
    )
    assert by_text['import { readFile, writeFile as wf } from "node:fs/promises";'].names == (
        "readFile",
        "writeFile",
    )
    assert by_text['import * as path from "path";'].module == "path"
    assert by_text['import "dotenv/config";'].module == "dotenv/config"
    assert by_text['const { Router, json: parseJson } = require("express");'].module == "express"
    assert by_text['const { Router, json: parseJson } = require("express");'].names == (
        "Router",
        "json",
    )
    assert by_text['const local = require("./helpers");'].module == "./helpers"
    assert by_text['require("reflect-metadata");'].module == "reflect-metadata"
    assert [i.start_line for i in imports] == sorted(i.start_line for i in imports)


# ----------------------------------------------------- typescript: function_bounds


def test_ts_function_bounds_and_stacked_decorators() -> None:
    source = _load(TS_FIXTURES, "function_bounds.ts")
    root = parse(source, "typescript")
    by_name = {f.name: f for f in iter_functions(root, source, "typescript")}

    assert set(by_name) == {"plain", "arrow", "findOne", "outer", "inner"}
    assert by_name["plain"].start_line == 3
    assert by_name["plain"].end_line == 5
    assert by_name["arrow"].start_line == 7
    assert by_name["arrow"].end_line == 7

    assert by_name["findOne"].start_line == 10
    assert by_name["findOne"].end_line == 14
    assert by_name["findOne"].decorators == ("@UseGuards(AuthGuard)", '@Get(":id")')

    inner = enclosing_function(root, source, 19, "typescript")
    assert inner is not None
    assert inner.name == "inner"


# ----------------------------------------------------------- typescript: calls


def test_ts_calls_and_tsx_queries() -> None:
    source = _load(TS_FIXTURES, "calls_and_dispatch.ts")
    root = parse(source, "typescript")
    fns = {f.name: f for f in iter_functions(root, source, "typescript")}

    static_body = root.descendant_for_byte_range(
        fns["staticCalls"].body_start_byte, fns["staticCalls"].end_byte
    )
    assert static_body is not None
    static_calls = iter_calls(static_body, source, "typescript")
    assert [(c.name, c.qualified_name) for c in static_calls] == [
        ("sanitize", "DOMPurify.sanitize"),
        ("identity", "identity"),
    ]

    eval_body = root.descendant_for_byte_range(
        fns["dynamicEval"].body_start_byte, fns["dynamicEval"].end_byte
    )
    assert eval_body is not None
    assert {c.name for c in iter_calls(eval_body, source, "typescript")} & dynamic_call_names(
        "typescript"
    ) == {"eval"}

    tsx_source = _load(TS_FIXTURES, "component.tsx")
    tsx_root = parse(tsx_source, "tsx")
    tsx_fns = {f.name: f for f in iter_functions(tsx_root, tsx_source, "tsx")}
    assert set(tsx_fns) == {"SafeGreeting", "ArrowGreeting"}
    tsx_calls = iter_calls(tsx_root, tsx_source, "tsx")
    assert any(c.qualified_name == "DOMPurify.sanitize" for c in tsx_calls)
    tsx_imports = iter_imports(tsx_root, tsx_source, "tsx")
    assert {i.module for i in tsx_imports} == {"react", "dompurify"}


# --------------------------------------------------------- typescript: imports


def test_ts_imports_cover_type_es_and_require() -> None:
    source = _load(TS_FIXTURES, "imports_mixed.ts")
    imports = iter_imports(parse(source, "typescript"), source, "typescript")
    by_text = {i.text: i for i in imports}

    assert by_text['import type { Request, Response } from "express";'].module == "express"
    assert by_text['import type { Request, Response } from "express";'].names == (
        "Request",
        "Response",
    )
    assert by_text['import Express, { Router } from "express";'].module == "express"
    assert by_text['import Express, { Router } from "express";'].names == ("Express", "Router")
    assert by_text['import * as zod from "zod";'].module == "zod"
    assert by_text['import legacy = require("legacy-pkg");'].module == "legacy-pkg"
    assert by_text['const { escapeHtml } = require("escape-html");'].module == "escape-html"
    assert by_text['const { escapeHtml } = require("escape-html");'].names == ("escapeHtml",)
