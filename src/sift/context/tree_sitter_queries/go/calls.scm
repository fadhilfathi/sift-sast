; Call expressions in Go, named where the AST allows.
;
; Matches bare calls (`plain(x)`) and selector calls (`http.HandleFunc(...)`,
; `html.EscapeString(x)`, `reflect.ValueOf(x).MethodByName(m)`). Calls whose
; target is an arbitrary expression (`factory(x)()`) match nothing for the
; outer call rather than inventing a callee name.

(call_expression
  function: [
    (identifier) @name
    (selector_expression field: (field_identifier) @name)
  ]
  arguments: (argument_list) @args) @call
