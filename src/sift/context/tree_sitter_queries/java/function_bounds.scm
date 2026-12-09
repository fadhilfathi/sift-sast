; Method, constructor, and lambda definitions in Java.
;
; Requires a body block so abstract/interface declarations without a body are
; excluded. Annotations inside `(modifiers)` are attached in queries.py so
; modifier order (e.g. `@GetMapping public` vs `public @Override`) never drops
; an annotation. Named variable lambdas (`Runnable r = () -> ...`) and
; anonymous lambdas deduplicate by @def byte span in queries.py.

(method_declaration
  name: (identifier) @name
  parameters: (formal_parameters) @params
  body: (block) @body) @def

(constructor_declaration
  name: (identifier) @name
  parameters: (formal_parameters) @params
  body: (constructor_body) @body) @def

(compact_constructor_declaration
  name: (identifier) @name
  body: (block) @body) @def

(variable_declarator
  name: (identifier) @name
  value: (lambda_expression body: (_) @body) @def) @wrapper

(lambda_expression
  body: (_) @body) @def
