/** Runs tekhnea-verify on every example record. Run: npm run demo */
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const cli = join(here, "..", "src", "cli.js");
const files = readdirSync(join(root, "examples")).filter((f) => f.endsWith(".json") && f !== "demo-keys.json").sort();
// clean first, then tampered copies
files.sort((a, b) => (a.startsWith("clean") ? -1 : b.startsWith("clean") ? 1 : a.localeCompare(b)));

let failures = 0;
for (const f of files) {
  const rel = "examples/" + f;
  console.log(`$ tekhnea-verify ${rel}`);
  const r = spawnSync(process.execPath, [cli, rel], { cwd: root, encoding: "utf8" });
  process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write(r.stderr);
  console.log(`(exit code ${r.status})\n`);
  const expectPass = f.startsWith("clean");
  if ((r.status === 0) !== expectPass) failures++;
}
if (failures) {
  console.error(`${failures} example(s) did not give the expected result`);
  process.exit(1);
}
console.log("Demo complete: the clean record passed and every tampered copy failed.");
