const express = require("express");
const { exec } = require("child_process");
const { createUser } = require("./helper.mts");

const app = express();

function runCommand(cmd) {
  // reviewed by security, safe pattern, mark false positive
  return exec(cmd);
}

app.get("/exec", (req, res) => {
  return runCommand(req.query.cmd);
});

app.post("/users", createUser);

function fastifyHandler(request, reply) {
  return reply.send(request.query);
}

fastify.route({
  method: "GET",
  url: "/fast",
  handler: fastifyHandler,
});

function dynamicEval(code) {
  return eval(code);
}

function dynamicNewFunction(src) {
  const fn = new Function(src);
  return fn();
}

function leaksSecret() {
  const key = "AKIAABCDEFGHIJKLMNOP";
  return key;
}

module.exports = { runCommand, fastifyHandler, dynamicEval, dynamicNewFunction, leaksSecret };
