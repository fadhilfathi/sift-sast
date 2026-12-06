import { program } from "commander";

function runCliTask(target) {
  return target;
}

program.command("deploy").action((opts) => {
  return runCliTask(opts.target);
});

export function cliEntry() {
  return process.argv.slice(2);
}
