/**
 * Local TRQP registry for development: cawg-trqp's HTTPTRQPService over the admin plugin's
 * time-aware AdminPolicyService, loaded with grants from a JSON file.
 * Usage: tsx scripts/dev_trqp.ts [grants.json] [port]
 */
import { readFileSync } from "node:fs";
import { HTTPTRQPService } from "@cognitiveproof/cawg-trqp";
import { AdminPolicyService, InMemoryAdminStore } from "@cognitiveproof/cawg-trqp-plugin-admin";

const file = process.argv[2] ?? "examples/trqp-grants.json";
const port = Number(process.argv[3] ?? 5050);
const store = new InMemoryAdminStore();
for (const g of JSON.parse(readFileSync(file, "utf8"))) await store.insertGrant(g);
new HTTPTRQPService(new AdminPolicyService({ store }) as any).app.listen(port, () => console.log(`TRQP registry on :${port} (${file})`));
