// Fixture for typescript/calls.scm, including generics and dynamic calls.

function identity<T>(val: T): T {
  return val;
}

function staticCalls(x: string): string {
  const clean = DOMPurify.sanitize(x);
  return identity<string>(clean);
}

function dynamicEval(code: string): unknown {
  return eval(code);
}

function dynamicFunction(src: string): unknown {
  const fn = new Function(src);
  return fn();
}

function uncapturableTarget(factory: (x: number) => () => number, x: number): number {
  return factory(x)();
}
