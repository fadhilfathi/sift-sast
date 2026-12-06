; Function definitions in JavaScript / JSX / MJS / CJS.
;
; Covers declarations, generators, class/object methods (with optional
; decorators), variable/property/export assignments, named function expressions,
; and anonymous callbacks (e.g. Express/Fastify route handlers). When a named
; pattern and an anonymous fallback both match the same inner function node,
; queries.py deduplicates by @def byte span and keeps the named match.

(function_declaration
  name: (identifier) @name
  parameters: (formal_parameters) @params
  body: (statement_block) @body) @def

(generator_function_declaration
  name: (identifier) @name
  parameters: (formal_parameters) @params
  body: (statement_block) @body) @def

(method_definition
  (decorator)* @deco
  name: [(property_identifier) (private_property_identifier)] @name
  parameters: (formal_parameters) @params
  body: (statement_block) @body) @def

(variable_declarator
  name: (identifier) @name
  value: [
    (arrow_function body: (_) @body)
    (function_expression body: (statement_block) @body)
    (generator_function body: (statement_block) @body)
  ] @def) @wrapper

(pair
  key: (property_identifier) @name
  value: [
    (arrow_function body: (_) @body)
    (function_expression body: (statement_block) @body)
    (generator_function body: (statement_block) @body)
  ] @def) @wrapper

(assignment_expression
  left: (member_expression property: (property_identifier) @name)
  right: [
    (arrow_function body: (_) @body)
    (function_expression body: (statement_block) @body)
    (generator_function body: (statement_block) @body)
  ] @def) @wrapper

(function_expression
  name: (identifier) @name
  body: (statement_block) @body) @def

(arrow_function body: (_) @body) @def
(function_expression body: (statement_block) @body) @def
(generator_function body: (statement_block) @body) @def
