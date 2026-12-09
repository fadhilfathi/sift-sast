"""Fixture tests for Go and Java tree-sitter queries."""

from __future__ import annotations

from pathlib import Path

from sift.context.queries import (
    DYNAMIC_CALL_NAMES,
    GO_DYNAMIC_CALL_NAMES,
    JAVA_DYNAMIC_CALL_NAMES,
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

GO_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "go"
JAVA_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "java"


def _load(directory: Path, name: str) -> bytes:
    return (directory / name).read_bytes()


# ---------------------------------------------------------- dispatch & packaging


def test_every_go_java_query_file_exists_on_disk() -> None:
    languages: tuple[LanguageName, ...] = ("go", "java")
    for lang in languages:
        for name in ("function_bounds", "calls", "imports"):
            assert query_source_path(name, lang).is_file(), f"{lang}/{name}.scm"


def test_language_for_path_maps_go_and_java_extensions() -> None:
    assert language_for_path("main.go") == "go"
    assert language_for_path("src/Main.java") == "java"
    assert language_for_path("src/Main.JAVA") == "java"
    assert language_for_path("README.md") is None


# ----------------------------------------------------------- go: function_bounds


def test_go_function_bounds_exact_spans() -> None:
    source = _load(GO_FIXTURES, "function_bounds.go")
    functions = iter_functions(parse(source, "go"), source, "go")
    by_name = {f.name: f for f in functions if f.name != "<anonymous>"}

    assert set(by_name) == {"plain", "handle", "outer", "inner", "varBound", "register", "caller"}

    assert by_name["plain"].start_line == 4
    assert by_name["plain"].end_line == 6
    assert by_name["handle"].start_line == 10
    assert by_name["handle"].end_line == 12
    assert by_name["outer"].start_line == 14
    assert by_name["outer"].end_line == 19
    assert by_name["inner"].start_line == 15
    assert by_name["inner"].end_line == 17
    assert by_name["varBound"].start_line == 21
    assert by_name["varBound"].end_line == 23


def test_go_enclosing_function_picks_innermost_and_inline_closure() -> None:
    source = _load(GO_FIXTURES, "function_bounds.go")
    root = parse(source, "go")
    assert enclosing_function(root, source, 2, "go") is None

    inner = enclosing_function(root, source, 16, "go")
    assert inner is not None
    assert inner.name == "inner"

    inline = enclosing_function(root, source, 31, "go")
    assert inline is not None
    assert inline.name == "<anonymous>"
    assert inline.start_line == 30
    assert inline.end_line == 32


# --------------------------------------------------------------------- go: calls


def test_go_calls_and_dynamic_dispatch() -> None:
    source = _load(GO_FIXTURES, "calls_and_dispatch.go")
    root = parse(source, "go")
    fns = {f.name: f for f in iter_functions(root, source, "go")}

    static_body = root.descendant_for_byte_range(
        fns["staticCalls"].body_start_byte, fns["staticCalls"].end_byte
    )
    assert static_body is not None
    static_calls = iter_calls(static_body, source, "go")
    assert [(c.name, c.qualified_name) for c in static_calls] == [
        ("Command", "exec.Command"),
        ("len", "len"),
    ]
    assert not ({c.name for c in static_calls} & dynamic_call_names("go"))

    dyn_body = root.descendant_for_byte_range(
        fns["dynamicReflect"].body_start_byte, fns["dynamicReflect"].end_byte
    )
    assert dyn_body is not None
    dyn_names = {c.name for c in iter_calls(dyn_body, source, "go")}
    assert dyn_names & GO_DYNAMIC_CALL_NAMES == {"MethodByName", "CallSlice"}

    uncap_body = root.descendant_for_byte_range(
        fns["uncapturableTarget"].body_start_byte, fns["uncapturableTarget"].end_byte
    )
    assert uncap_body is not None
    assert [c.name for c in iter_calls(uncap_body, source, "go")] == ["factory"]
    assert "exec" in DYNAMIC_CALL_NAMES


# ------------------------------------------------------------------- go: imports


def test_go_imports_cover_single_grouped_alias_blank_and_dot() -> None:
    source = _load(GO_FIXTURES, "imports_mixed.go")
    imports = iter_imports(parse(source, "go"), source, "go")
    by_mod = {i.module: i for i in imports}

    assert set(by_mod) == {"fmt", "net/http", "os/exec", "embed", "math"}
    assert by_mod["fmt"].names == ()
    assert by_mod["net/http"].names == ()
    assert by_mod["os/exec"].names == ("myexec",)
    assert by_mod["embed"].names == ()
    assert by_mod["math"].names == ()
    assert [i.start_line for i in imports] == sorted(i.start_line for i in imports)


# --------------------------------------------------------- java: function_bounds


def test_java_function_bounds_constructors_annotations_and_lambdas() -> None:
    source = _load(JAVA_FIXTURES, "FunctionBounds.java")
    root = parse(source, "java")
    functions = iter_functions(root, source, "java")
    by_name = {f.name: f for f in functions if f.name != "<anonymous>"}

    assert set(by_name) == {"FunctionBounds", "plain", "annotated", "task", "helper", "anon"}
    assert by_name["FunctionBounds"].start_line == 5
    assert by_name["FunctionBounds"].end_line == 7
    assert by_name["plain"].start_line == 9
    assert by_name["plain"].end_line == 11
    assert by_name["annotated"].start_line == 13
    assert by_name["annotated"].end_line == 19
    assert by_name["annotated"].decorators == ("@Override", '@GetMapping("/items")')

    assert enclosing_function(root, source, 2, "java") is None
    task = enclosing_function(root, source, 16, "java")
    assert task is not None
    assert task.name == "task"

    anon = enclosing_function(root, source, 23, "java")
    assert anon is not None
    assert anon.name == "anon"


# ------------------------------------------------------------------- java: calls


def test_java_calls_constructors_and_dynamic_dispatch() -> None:
    source = _load(JAVA_FIXTURES, "CallsAndDispatch.java")
    root = parse(source, "java")
    fns = {f.name: f for f in iter_functions(root, source, "java")}

    static_body = root.descendant_for_byte_range(
        fns["staticCalls"].body_start_byte, fns["staticCalls"].end_byte
    )
    assert static_body is not None
    static_calls = iter_calls(static_body, source, "java")
    assert [(c.name, c.qualified_name) for c in static_calls] == [
        ("ProcessBuilder", "ProcessBuilder"),
        ("forHtml", "Encode.forHtml"),
        ("toString", "pb.toString"),
    ]
    assert not ({c.name for c in static_calls} & dynamic_call_names("java"))

    dyn_body = root.descendant_for_byte_range(
        fns["dynamicReflect"].body_start_byte, fns["dynamicReflect"].end_byte
    )
    assert dyn_body is not None
    dyn_names = {c.name for c in iter_calls(dyn_body, source, "java")}
    assert dyn_names & JAVA_DYNAMIC_CALL_NAMES == {"forName", "getMethod", "newInstance"}

    gen_body = root.descendant_for_byte_range(
        fns["genericNew"].body_start_byte, fns["genericNew"].end_byte
    )
    assert gen_body is not None
    gen_calls = iter_calls(gen_body, source, "java")
    assert [(c.name, c.qualified_name) for c in gen_calls] == [
        ("ArrayList", "java.util.ArrayList<String>"),
    ]


# ----------------------------------------------------------------- java: imports


def test_java_imports_cover_regular_static_and_wildcard() -> None:
    source = _load(JAVA_FIXTURES, "ImportsMixed.java")
    imports = iter_imports(parse(source, "java"), source, "java")
    by_text = {i.text: i for i in imports}

    assert by_text["import java.util.List;"].module == "java.util.List"
    assert by_text["import java.util.List;"].names == ("List",)
    assert by_text["import java.sql.*;"].module == "java.sql"
    assert by_text["import java.sql.*;"].names == ("*",)
    assert by_text["import static org.owasp.encoder.Encode.forHtml;"].module == (
        "org.owasp.encoder.Encode"
    )
    assert by_text["import static org.owasp.encoder.Encode.forHtml;"].names == ("forHtml",)
    assert by_text["import static java.lang.Math.*;"].module == "java.lang.Math"
    assert by_text["import static java.lang.Math.*;"].names == ("*",)
    assert [i.start_line for i in imports] == sorted(i.start_line for i in imports)
