// Fixture for javascript/calls.scm, including JS_DYNAMIC_CALL_NAMES cases.

const cp = require("child_process");

function staticCalls(cmd) {
  cp.exec(cmd);
  return String(cmd);
}

function dynamicEval(code) {
  return eval(code);
}

function dynamicFunction(src) {
  const fn = new Function("x", src);
  return fn(1);
}

function uncapturableTarget(factory, x) {
  return factory(x)();
}
