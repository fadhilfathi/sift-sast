; Call and constructor expressions in TypeScript and TSX.
;
; Matches bare calls (`eval(x)`), member calls (`DOMPurify.sanitize(x)`),
; generic calls (`fn<T>(x)`), and `new` expressions (`new Function(src)`).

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
