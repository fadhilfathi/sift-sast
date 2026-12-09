// Fixture for go/calls.scm, including GO_DYNAMIC_CALL_NAMES cases.
package sample

import (
	"os/exec"
	"reflect"
)

func staticCalls(cmd string) {
	_ = exec.Command("sh", "-c", cmd)
	_ = len(cmd)
}

func dynamicReflect(target any, name string) {
	v := reflect.ValueOf(target).MethodByName(name)
	_ = v.CallSlice(nil)
}

func uncapturableTarget(factory func(int) func()) {
	factory(1)()
}
