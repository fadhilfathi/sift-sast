; Call and constructor expressions in JavaScript, named where the AST allows.
;
; Matches bare calls (`eval(x)`), member calls (`DOMPurify.sanitize(x)`), and
; `new` expressions (`new Function(src)`) so dynamic dispatch and sanitizers
; are detected uniformly. Calls whose target is an arbitrary expression
; (`factory(x)()`) match nothing for the outer call rather than guessing a name.

(call_expression
  function: [
    (identifier) @name
    (member_expression property: (property_identifier) @name)
  ]
  arguments: (arguments) @args) @call

(new_expression
  constructor: [
    (identifier) @name
    (member_expression property: (property_identifier) @name)
  ]
  arguments: (arguments) @args) @call
