#!/usr/bin/env node
/** Starts the HTTP service. Usage: server [--config config/verifier.yaml] [--port 8080] */
import { Command } from "commander";
import { ConfigError, loadConfig } from "./config.js";
import { createApp } from "./http.js";
import { CredentialVerifier } from "./pipeline.js";

const program = new Command()
  .option("-c, --config <path>", "config file", process.env.VERIFIER_CONFIG ?? "config/verifier.yaml")
  .option("-p, --port <port>", "port", process.env.PORT ?? "8080")
  .parse();
const opts = program.opts();

try {
  const verifier = new CredentialVerifier(loadConfig(opts.config));
  createApp(verifier).listen(Number(opts.port), () => {
    console.log(`credential-verifying-service on :${opts.port} (${verifier.config.credentialTypes.length} credential types, ${verifier.trustList.description}, ${verifier.registries.description})`);
  });
} catch (e) {
  console.error(e instanceof ConfigError ? `Configuration error: ${e.message}` : e);
  process.exit(2);
}
