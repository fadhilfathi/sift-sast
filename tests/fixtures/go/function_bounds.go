// Fixture for go/function_bounds.scm: functions, methods, closures, nesting.
package sample

func plain(x int) int {
	return x + 1
}

type Service struct{}

func (s *Service) handle(x int) int {
	return x * 2
}

func outer(a int) int {
	inner := func(b int) int {
		return a + b
	}
	return inner(a)
}

var varBound = func(v int) int {
	return v
}

func register(fn func(int) int) int {
	return fn(1)
}

func caller() int {
	return register(func(n int) int {
		return n + 3
	})
}
