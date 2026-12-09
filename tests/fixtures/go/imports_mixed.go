// Fixture for go/imports.scm covering single, grouped, aliased, blank, and dot imports.
package sample

import "fmt"

import (
	"net/http"
	myexec "os/exec"
	_ "embed"
	. "math"
)

func useImports() {
	fmt.Println(Sqrt(4))
	_ = http.MethodGet
	_ = myexec.ErrNotFound
}
