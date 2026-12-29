import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import vm from "node:vm";
import { verifyRecord } from "../src/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const cli = join(root, "dist", "src", "cli.js");
const cleanPath = join(root, "test-vectors", "clean-net-terms.json");
const clean = readFileSync(cleanPath, "utf8");
const keys = JSON.parse(readFileSync(join(root, "test-vectors", "trusted-keys.test-only.json"), "utf8")) as Record<string, string>;
const seal = (JSON.parse(clean) as { seal: { final_hash: string } }).seal.final_hash;
const typo = { "dana-okafro": keys["dana-okafor"]! };
const mixed = { ...keys, ...typo };

vm.runInThisContext(readFileSync(join(root, "viewer", "verifier.js"), "utf8"));
const browser = (globalThis as unknown as { TekhneaVerifier: { verifyRecord(input: string, options?: unknown): Promise<unknown> } }).TekhneaVerifier;

const unmatched = (ws: string[]) => ws.filter((w) => w.includes("match no participant"));

test("QA-021: unmatched trusted-key ids produce a named warning in the library and browser verifier", async () => {
  for (const trustedKeys of [typo, mixed]) {
    const ref = verifyRecord(clean, { trustedKeys });
    assert.equal(ref.ok, true);
    const w = unmatched(ref.warnings);
    assert.equal(w.length, 1);
    assert.match(w[0]!, /^WARNING: .* "dana-okafro" match no participant/);
    assert.deepEqual(await browser.verifyRecord(clean, { trustedKeys }), ref);
  }
  const proto = JSON.parse('{"__proto__": ' + JSON.stringify(keys["dana-okafor"]) + "}") as Record<string, string>;
  assert.match(unmatched(verifyRecord(clean, { trustedKeys: proto }).warnings)[0]!, /"__proto__"/);
  assert.deepEqual(unmatched(verifyRecord(clean, { trustedKeys: keys }).warnings), []);
});

test("QA-021: CLI and --render warn about unmatched trusted-key ids", () => {
  const dir = mkdtempSync(join(tmpdir(), "agent-thread-unmatched-"));
  try {
    const file = join(dir, "keys.json");
    writeFileSync(file, JSON.stringify(mixed));
    const runs = [
      [ "--trusted-key", "dana-okafro=" + keys["dana-okafor"]!],
      ["--trusted-keys", file],
      ["--render", "--trusted-keys", file],
    ];
    for (const args of runs) {
      const r = spawnSync(process.execPath, [cli, ...args, cleanPath], { encoding: "utf8" });
      assert.equal(r.status, 0, r.stderr);
      const out = args[0] === "--render" ? r.stderr : r.stdout;
      assert.match(out, /WARNING: trusted key id\(s\) "dana-okafro" match no participant/);
    }
    const j = spawnSync(process.execPath, [cli, "--json", "--trusted-keys", file, cleanPath], { encoding: "utf8" });
    assert.equal(j.status, 0);
    assert.equal(unmatched((JSON.parse(j.stdout) as { warnings: string[] }).warnings).length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function findChrome(): string | null {
  if (process.env.TEKHNEA_SKIP_BROWSER === "1") return null;
  for (const c of [process.env.CHROME_BIN, "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"].filter(Boolean) as string[]) {
    if (spawnSync(c, ["--version"], { encoding: "utf8" }).status === 0) return c;
  }
  return null;
}
const chrome = findChrome();

test("QA-021: viewer does not anchor a PASS on unmatched trusted keys", { skip: chrome ? false : "no Chrome/Chromium found" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "agent-thread-unmatched-"));
  try {
    const bundle = spawnSync(process.execPath, [cli, "--render", cleanPath], { encoding: "utf8" }).stdout;
    const cases = [
      { keys: typo, seal: "", anchor: "unanchored" },
      { keys: mixed, seal: "", anchor: "unanchored" },
      { keys: keys, seal: "", anchor: "anchored" },
      { keys: typo, seal, anchor: "anchored" },
    ];
    cases.forEach((c, i) => {
      const script =
        "<script>document.getElementById('keys').value=" + JSON.stringify(JSON.stringify(c.keys)) + ";" +
        "document.getElementById('sealcheck').value=" + JSON.stringify(c.seal) + ";TekhneaViewer.recheck();</" + "script>";
      const file = join(dir, i + ".html");
      writeFileSync(file, bundle.replace("</body>", () => script + "</body>"));
      const dom = spawnSync(chrome!, ["--headless=new", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=8000", "--dump-dom", pathToFileURL(file).href], {
        encoding: "utf8", timeout: 60000,
      });
      const v = /<section id="verdict"[^>]*>[\s\S]*?<\/section>/.exec(dom.stdout);
      assert.ok(v, "verdict rendered");
      assert.match(v![0], /data-verdict="PASS"/);
      assert.ok(v![0].includes('data-anchor="' + c.anchor + '"'), v![0]);
      if (c.keys !== keys) {
        assert.match(v![0], /dana-okafro/);
        assert.doesNotMatch(v![0], /PASS \(confirmed with[^<]*trusted keys/);
      }
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
