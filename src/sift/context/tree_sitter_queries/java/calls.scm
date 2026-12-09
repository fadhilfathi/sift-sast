; Method invocations and constructor calls in Java.
;
; Matches bare/qualified method invocations (`helper(x)`, `Encode.forHtml(x)`,
; `Class.forName(x)`) and `new` object creation (`new ProcessBuilder(x)`,
; `new pkg.Foo<String>(x)`).

(method_invocation
  name: (identifier) @name
  arguments: (argument_list) @args) @call

(object_creation_expression
  type: [
    (type_identifier) @name
    (scoped_type_identifier (type_identifier) @name .)
    (generic_type (type_identifier) @name)
    (generic_type (scoped_type_identifier (type_identifier) @name .))
  ]
  arguments: (argument_list) @args) @call
