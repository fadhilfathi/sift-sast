; Import specifications in Go.
;
; Captures each `(import_spec)` individually rather than `(import_declaration)`
; so grouped `import ( ... )` blocks emit one ImportStmt per imported package,
; each with its own line number, alias, and module path.

(import_spec) @import
