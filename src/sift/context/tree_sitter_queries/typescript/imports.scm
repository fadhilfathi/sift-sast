; Import statements and CommonJS require() forms in TypeScript and TSX.
;
; `(import_statement)` covers ES imports, `import type { ... } from '...'`,
; and `import x = require('...')`. The remaining patterns cover CommonJS
; `require('...')` bindings and bare side-effect calls.

(import_statement) @import

(lexical_declaration
  (variable_declarator
    value: (call_expression
      function: (identifier) @_fn
      (#eq? @_fn "require")))) @import

(variable_declaration
  (variable_declarator
    value: (call_expression
      function: (identifier) @_fn
      (#eq? @_fn "require")))) @import

(expression_statement
  (call_expression
    function: (identifier) @_fn
    (#eq? @_fn "require"))) @import
