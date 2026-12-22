#!/usr/bin/env node
/** verify-credential <file|-> [--config path] [--issuance-time t] [--fail-fast] [--json] */
import { readFileSync } from "node:fs";
import { Command } from "commander";
import { ConfigError, loadConfig } from "./config.js";
import { CredentialVerifier } from "./pipeline.js";
import { renderText } from "./report.js";

const program = new Command()
  .argument("<file>", "file with the VC-JWT or JSON-LD credential (or - for stdin)")
  .option("-c, --config <path>", "config file", process.env.VERIFIER_CONFIG ?? "config/verifier.yaml")
  .option("-t, --issuance-time <time>", "issuance time from the upstream timestamp service (RFC 3339)")
  .option("--fail-fast", "stop at the first failing stage")
  .option("--json", "print the JSON report")
  .parse();
const opts = program.opts();
const file = program.args[0];

try {
  const text = readFileSync(file === "-" ? 0 : file, "utf8").trim();
  // A JSON object is a JSON-LD credential with an embedded proof; anything else is a VC-JWT.
  const input = text.startsWith("{") ? { credential: JSON.parse(text) } : { jwt: text };
  const verifier = new CredentialVerifier(loadConfig(opts.config));
  const report = await verifier.verify({ ...input, issuanceTime: opts.issuanceTime }, { failFast: !!opts.failFast });
  console.log(opts.json ? JSON.stringify(report, null, 2) : renderText(report));
  process.exit(report.verified ? 0 : 1);
} catch (e) {
  console.error(e instanceof ConfigError ? `Configuration error: ${e.message}` : e);
  process.exit(2);
}
