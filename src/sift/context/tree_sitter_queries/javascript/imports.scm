; Import statements and CommonJS require() forms in JavaScript.
;
; Captured whole so queries.py can extract the module specifier and imported
; names per syntactic form (ES `import ... from '...'` vs CJS `require('...')`).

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
