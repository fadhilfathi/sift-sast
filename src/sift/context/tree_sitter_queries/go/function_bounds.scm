; Function, method, and func-literal definitions in Go.
;
; Covers package functions, receiver methods, variable-bound closures
; (`fn := func(...) { ... }` / `var fn = func(...) { ... }`), and anonymous
; inline callbacks (e.g. `http.HandleFunc("/path", func(...) { ... })`).
; When a named binding pattern and the anonymous fallback both match the same
; `func_literal`, queries.py deduplicates by @def byte span and keeps the named
; match.

(function_declaration
  name: (identifier) @name
  parameters: (parameter_list) @params
  body: (block) @body) @def

(method_declaration
  name: (field_identifier) @name
  parameters: (parameter_list) @params
  body: (block) @body) @def

(short_var_declaration
  left: (expression_list . (identifier) @name .)
  right: (expression_list . (func_literal body: (block) @body) @def .)) @wrapper

(var_spec
  name: (identifier) @name
  value: (expression_list . (func_literal body: (block) @body) @def .)) @wrapper

(func_literal
  body: (block) @body) @def
