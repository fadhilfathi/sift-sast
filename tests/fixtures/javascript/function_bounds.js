// Fixture for javascript/function_bounds.scm. Line numbers are asserted exactly.

function plain(x) {
  return x + 1;
}

async function asyncFn(y) {
  return y;
}

function* genFn(z) {
  yield z;
}

const arrowConcise = (a) => a + 1;

const arrowBlock = (a, b) => {
  return a + b;
};

const exprFn = function namedExpr(c) {
  return c;
};

class Widget {
  @Get("/w")
  method(a) {
    return a;
  }
}

function outer(n) {
  function inner(m) {
    return m * 2;
  }
  return inner(n);
}

app.get("/inline", (req, res) => {
  return res.send("ok");
});
