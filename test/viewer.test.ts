import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import vm from "node:vm";
import { verifyRecord } from "../src/index.js";
import { buildViewerHtml } from "../src/viewer-build.js";
import { generateBrowserVerifier } from "../src/build-browser-verifier.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const vectorsDir = join(root, "test-vectors");
const cli = join(root, "dist", "src", "cli.js");
const viewerHtml = readFileSync(join(root, "viewer", "index.html"), "utf8");

interface BrowserVerifier {
  verifyRecord(input: string, options?: Record<string, unknown>): Promise<unknown>;
}
function loadBrowserVerifier(): BrowserVerifier {
  const m = /<script id="tekhnea-verifier">([\s\S]*?)<\/script>/.exec(viewerHtml);
  assert.ok(m, "viewer/index.html contains the inlined verifier");
  vm.runInThisContext(m![1]!);
  return (globalThis as unknown as { TekhneaVerifier: BrowserVerifier }).TekhneaVerifier;
}

const vectorFiles = readdirSync(vectorsDir)
  .filter((f) => f.endsWith(".json") && f !== "expected.json" && f !== "keys.test-only.json" && f !== "trusted-keys.test-only.json")
  .sort();

test("viewer: index.html is built from template.html and verifier.js", () => {
  assert.equal(viewerHtml, buildViewerHtml(root), "viewer/index.html is stale; run npm run viewer:build");
});

test("viewer: verifier.js is generated from the compiled reference verifier", () => {
  assert.equal(
    readFileSync(join(root, "viewer", "verifier.js"), "utf8"),
    generateBrowserVerifier(),
    "viewer/verifier.js is stale or was edited by hand; run npm run viewer:build",
  );
});

test("viewer: makes no network calls and needs no build step", () => {
  assert.ok(!/<script[^>]+src=/i.test(viewerHtml), "no external scripts");
  assert.ok(!/<link[^>]+href=/i.test(viewerHtml), "no external stylesheets");
  assert.ok(/connect-src 'none'/.test(viewerHtml), "CSP blocks network connections");
  assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon/.test(viewerHtml), "no network APIs used");
});

test("viewer: browser verifier matches the reference verifier on every test vector", async () => {
  const V = loadBrowserVerifier();
  assert.equal(vectorFiles.length, 8);
  assert.ok(vectorFiles.includes("tampered-resigned-attacker-keys.json"));
  for (const f of vectorFiles) {
    const text = readFileSync(join(vectorsDir, f), "utf8");
    for (const options of [{}, { requireSeal: true }, { requireSignatures: true }]) {
      const ref = verifyRecord(text, options);
      const web = await V.verifyRecord(text, options);
      assert.deepEqual(web, ref, f + " " + JSON.stringify(options));
    }
  }
});

test("viewer: browser verifier matches the reference with trusted keys and expected seals on every vector", async () => {
  const V = loadBrowserVerifier();
  const keys = JSON.parse(readFileSync(join(vectorsDir, "trusted-keys.test-only.json"), "utf8")) as Record<string, string>;
  const seal = (JSON.parse(readFileSync(join(vectorsDir, "clean-net-terms.json"), "utf8")) as { seal: { final_hash: string } }).seal.final_hash;
  const partial = { "sam-reyes": keys["sam-reyes"]! };
  const optionSets: Record<string, unknown>[] = [
    { trustedKeys: keys },
    { trustedKeys: keys, requireSignatures: true },
    { trustedKeys: partial },
    { expectedSeal: seal },
    { expectedSeal: "sha256:" + "0".repeat(64) },
    { trustedKeys: keys, expectedSeal: seal },
  ];
  for (const f of vectorFiles) {
    const bytes = new Uint8Array(readFileSync(join(vectorsDir, f)));
    for (const options of optionSets) {
      assert.deepEqual(await V.verifyRecord(bytes as never, options), verifyRecord(bytes, options as never), f + " " + JSON.stringify(options));
    }
  }
  const forged = new Uint8Array(readFileSync(join(vectorsDir, "tampered-resigned-attacker-keys.json")));
  const r = (await V.verifyRecord(forged as never, { trustedKeys: keys })) as { ok: boolean; errors: { kind: string; seq: number | null }[] };
  assert.equal(r.ok, false);
  assert.equal(r.errors[0]!.kind, "bad_signature");
  assert.equal(r.errors[0]!.seq, 1);
});

test("viewer: browser verifier matches the reference on malformed and edge-case inputs", async () => {
  const V = loadBrowserVerifier();
  const clean = readFileSync(join(vectorsDir, "clean-net-terms.json"), "utf8");
  const inputs = [
    "",
    "not json",
    "[]",
    "null",
    "{}",
    '{"header": {}, "events": []}',
    "\uFEFF" + clean,
    clean.replace('"seq": 3', '"seq": 3, "seq": 3'),
    clean.replace('"goal"', '"goal", "goal"'),
    JSON.stringify({ header: JSON.parse(clean).header }),
    clean.replace(/"event_count": 11/, '"event_count": 12'),
    clean.replace('"kind": "agent"', '"kind": "robot"'),
    clean.slice(0, 500),
    '{"header":{"format":"tekhnea.handoff/v0","handoff_id":"x","created_at":"2026-01-01T00:00:00Z","participants":[{"id":"a","kind":"human","side":"s"}]},"events":[],"extra":1}',
    // QA-003: impossible dates and hour 24
    clean.replace('"created_at": "2026-12-14T15:02:00.000Z"', '"created_at": "2026-02-30T15:02:00.000Z"'),
    clean.replace('"ts": "2026-12-14T15:02:00.000Z"', '"ts": "2026-12-14T24:02:00.000Z"'),
    // QA-005: nesting depth
    "[".repeat(70) + "]".repeat(70),
    "[".repeat(64) + "]".repeat(64),
    clean.replace('"body": {', '"body": ' + "[".repeat(70) + "]".repeat(70) + ", " + '"x": {'),
    // QA-006: unknown top-level fields, including __proto__
    clean.replace(/^\s*\{/, '{"extra_top": 1,'),
    clean.replace(/^\s*\{/, '{"__proto__": {"x": 1},'),
  ];
  for (const text of inputs) {
    assert.deepEqual(await V.verifyRecord(text), verifyRecord(text), JSON.stringify(text.slice(0, 60)));
  }
  // The QA edge cases must fail the same way in both.
  const unknown = verifyRecord(clean.replace(/^\s*\{/, '{"extra_top": 1,'));
  assert.equal(unknown.ok, false);
  assert.equal(unknown.errors[0]!.kind, "malformed");
  // QA-007: invalid UTF-8 bytes
  const badUtf8 = new Uint8Array([...new TextEncoder().encode(clean), 0xff]);
  const refBad = verifyRecord(badUtf8);
  assert.equal(refBad.errors[0]!.message, "File is not valid UTF-8: invalid encoding.");
  assert.deepEqual(await V.verifyRecord(badUtf8 as never), refBad);
  const seal = (JSON.parse(clean) as { seal: { final_hash: string } }).seal.final_hash;
  assert.deepEqual(await V.verifyRecord(clean, { expectedSeal: seal }), verifyRecord(clean, { expectedSeal: seal }));
  assert.deepEqual(
    await V.verifyRecord(clean, { expectedSeal: "sha256:" + "0".repeat(64) }),
    verifyRecord(clean, { expectedSeal: "sha256:" + "0".repeat(64) }),
  );
});

test("cli: --render writes a standalone share bundle with the record embedded", () => {
  const r = spawnSync(process.execPath, [cli, "--render", join(vectorsDir, "clean-net-terms.json")], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /^PASS/);
  assert.ok(r.stdout.startsWith("<!doctype html>"));
  const m = /<script type="application\/json" id="embedded-record">([\s\S]*?)<\/script>/.exec(r.stdout);
  assert.ok(m);
  const embedded = JSON.parse(m![1]!) as unknown;
  assert.deepEqual(embedded, JSON.parse(readFileSync(join(vectorsDir, "clean-net-terms.json"), "utf8")));
  assert.ok(!m![1]!.includes("<"), "embedded JSON cannot close the script element");

  const bad = spawnSync(process.execPath, [cli, "--render", join(vectorsDir, "tampered-edited-message.json")], { encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /EDITED at event 5/);
  assert.ok(bad.stdout.startsWith("<!doctype html>"), "bundle is still written for a failing record");

  const two = spawnSync(process.execPath, [cli, "--render", "a.json", "b.json"], { encoding: "utf8" });
  assert.equal(two.status, 2);
});

test("cli: --render escapes <\/script> inside record content", () => {
  const dir = mkdtempSync(join(tmpdir(), "agent-thread-"));
  const clean = JSON.parse(readFileSync(join(vectorsDir, "clean-net-terms.json"), "utf8")) as { header: { goal?: string } };
  clean.header.goal = "<\/script><script>alert(1)<\/script>";
  const file = join(dir, "r.json");
  writeFileSync(file, JSON.stringify(clean));
  const r = spawnSync(process.execPath, [cli, "--render", file], { encoding: "utf8" });
  const m = /<script type="application\/json" id="embedded-record">([\s\S]*?)<\/script>/.exec(r.stdout);
  assert.ok(m);
  assert.ok(!m![1]!.includes("<\/script"));
  assert.equal((JSON.parse(m![1]!) as { header: { goal: string } }).header.goal, "<\/script><script>alert(1)<\/script>");
});

// Headless Chrome check: the real browser viewer must show the same verdict as the CLI on every vector.
function findChrome(): string | null {
  if (process.env.TEKHNEA_SKIP_BROWSER === "1") return null;
  for (const c of [process.env.CHROME_BIN, "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"].filter(Boolean) as string[]) {
    const r = spawnSync(c, ["--version"], { encoding: "utf8" });
    if (r.status === 0) return c;
  }
  return null;
}

const chrome = findChrome();

test("viewer: headless browser shows the CLI verdict on every test vector", { skip: chrome ? false : "no Chrome/Chromium found" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "agent-thread-viewer-"));
  for (const f of vectorFiles) {
    const bundle = join(dir, f.replace(/\.json$/, ".html"));
    const rendered = spawnSync(process.execPath, [cli, "--render", join(vectorsDir, f)], { encoding: "utf8" });
    writeFileSync(bundle, rendered.stdout);
    const dom = spawnSync(
      chrome!,
      ["--headless=new", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=5000", "--dump-dom", pathToFileURL(bundle).href],
      { encoding: "utf8", timeout: 60000 },
    );
    const tag = /<section id="verdict"[^>]*>/.exec(dom.stdout);
    assert.ok(tag, f + ": verdict rendered\n" + dom.stderr.slice(0, 500));
    const attr = (name: string) => new RegExp(name + '="([^"]*)"').exec(tag![0])?.[1];
    const ref = verifyRecord(readFileSync(join(vectorsDir, f), "utf8"));
    if (ref.ok) {
      assert.equal(attr("data-verdict"), "PASS", f);
    } else {
      assert.equal(attr("data-verdict"), "FAIL", f);
      assert.equal(attr("data-code"), ref.errors[0]!.kind.toUpperCase(), f);
      assert.equal(attr("data-event"), ref.errors[0]!.seq === null ? "" : String(ref.errors[0]!.seq), f);
    }
    assert.match(dom.stdout, /AI agent involved/, f + ": disclosure banner shown");
  }
});

test("cli: --render works with trusted-key options and keeps invalid UTF-8 bytes", () => {
  const keys = join(vectorsDir, "trusted-keys.test-only.json");
  const forged = spawnSync(
    process.execPath,
    [cli, "--render", "--trusted-keys", keys, join(vectorsDir, "tampered-resigned-attacker-keys.json")],
    { encoding: "utf8" },
  );
  assert.equal(forged.status, 1, forged.stderr);
  assert.match(forged.stderr, /BAD_SIGNATURE at event 1/);
  assert.ok(forged.stdout.startsWith("<!doctype html>"));

  const dir = mkdtempSync(join(tmpdir(), "agent-thread-"));
  const file = join(dir, "badutf8.json");
  writeFileSync(file, Buffer.concat([readFileSync(join(vectorsDir, "clean-net-terms.json")), Buffer.from([0xff])]));
  const bad = spawnSync(process.execPath, [cli, "--render", file], { encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /id="embedded-record" data-encoding="base64">/);
});

function withAnchorScript(html: string, keys: string, seal: string): string {
  const inj =
    "<script>window.addEventListener('load',function(){setTimeout(function(){" +
    "document.getElementById('keys').value=" + JSON.stringify(keys) + ";" +
    "document.getElementById('sealcheck').value=" + JSON.stringify(seal) + ";" +
    "TekhneaViewer.recheck();},200);});</script>";
  return html.replace("</body>", inj + "</body>");
}

test("viewer: headless browser anchors verdicts with trusted keys or a separate seal", { skip: chrome ? false : "no Chrome/Chromium found" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "agent-thread-viewer-"));
  const keys = readFileSync(join(vectorsDir, "trusted-keys.test-only.json"), "utf8");
  const seal = (JSON.parse(readFileSync(join(vectorsDir, "clean-net-terms.json"), "utf8")) as { seal: { final_hash: string } }).seal.final_hash;
  const bundle = (f: string) => spawnSync(process.execPath, [cli, "--render", join(vectorsDir, f)], { encoding: "utf8" }).stdout;
  const cases: { name: string; html: string; verdict: string; code?: string; event?: string; anchor?: string; text?: RegExp }[] = [
    { name: "clean unanchored", html: bundle("clean-net-terms.json"), verdict: "PASS", anchor: "unanchored", text: /Checked for internal consistency only\. Add the other side's keys or the seal you were given to confirm who signed it\./ },
    { name: "resigned unanchored", html: bundle("tampered-resigned-attacker-keys.json"), verdict: "PASS", anchor: "unanchored", text: /consistency only/ },
    { name: "clean + trusted keys", html: withAnchorScript(bundle("clean-net-terms.json"), keys, ""), verdict: "PASS", anchor: "anchored" },
    { name: "clean + separate seal", html: withAnchorScript(bundle("clean-net-terms.json"), "", seal), verdict: "PASS", anchor: "anchored" },
    { name: "resigned + trusted keys", html: withAnchorScript(bundle("tampered-resigned-attacker-keys.json"), keys, ""), verdict: "FAIL", code: "BAD_SIGNATURE", event: "1" },
    { name: "clean + wrong seal", html: withAnchorScript(bundle("clean-net-terms.json"), "", "sha256:" + "0".repeat(64)), verdict: "FAIL", code: "EDITED" },
    { name: "clean + malformed seal", html: withAnchorScript(bundle("clean-net-terms.json"), "", "sha256:xyz"), verdict: "INPUT_ERROR", text: /sha256: followed by 64 lowercase hex/ },
    { name: "edited", html: bundle("tampered-edited-message.json"), verdict: "FAIL", code: "EDITED", event: "5" },
  ];
  cases.forEach((c, i) => {
    const file = join(dir, "case" + i + ".html");
    writeFileSync(file, c.html);
    const dom = spawnSync(
      chrome!,
      ["--headless=new", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=8000", "--dump-dom", pathToFileURL(file).href],
      { encoding: "utf8", timeout: 60000 },
    );
    const tag = /<section id="verdict"[^>]*>/.exec(dom.stdout);
    assert.ok(tag, c.name + ": verdict rendered");
    const attr = (name: string) => new RegExp(name + '="([^"]*)"').exec(tag![0])?.[1];
    assert.equal(attr("data-verdict"), c.verdict, c.name);
    if (c.code !== undefined) assert.equal(attr("data-code"), c.code, c.name);
    if (c.event !== undefined) assert.equal(attr("data-event"), c.event, c.name);
    if (c.anchor !== undefined) assert.equal(attr("data-anchor"), c.anchor, c.name);
    if (c.text) assert.match(dom.stdout, c.text, c.name);
  });
});
