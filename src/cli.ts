#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { renderShareBundle } from "./viewer-build.js";
import { verifyRecord } from "./verify.js";
import type { VerifyResult } from "./types.js";

const VERSION = "0.1.0";

const HELP = `tekhnea-verify ${VERSION} — check a Tekhnea handoff record for tampering

Usage:
  tekhnea-verify [options] <record.json> [more.json ...]

Options:
  --json                  Print the result as JSON
  --seal <sha256:...>     Expected seal final_hash, obtained independently (e.g. from the other side)
  --require-seal          Fail if the record is not sealed
  --require-signatures    Fail if any event or the seal is unsigned
  --render                Write a standalone HTML share bundle with the record embedded
                          to standard output (one record): tekhnea-verify --render r.json > record.html
  -h, --help              Show this help
  -v, --version           Show version

Exit codes: 0 = PASS, 1 = FAIL, 2 = usage or file error
`;

interface Args {
  files: string[];
  json: boolean;
  seal?: string;
  requireSeal: boolean;
  requireSignatures: boolean;
  render: boolean;
  help: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): Args | string {
  const a: Args = { files: [], json: false, requireSeal: false, requireSignatures: false, render: false, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") a.json = true;
    else if (arg === "--require-seal") a.requireSeal = true;
    else if (arg === "--require-signatures") a.requireSignatures = true;
    else if (arg === "--render") a.render = true;
    else if (arg === "-h" || arg === "--help") a.help = true;
    else if (arg === "-v" || arg === "--version") a.version = true;
    else if (arg === "--seal") {
      const v = argv[++i];
      if (!v) return "--seal needs a value";
      a.seal = v;
    } else if (arg.startsWith("--seal=")) a.seal = arg.slice(7);
    else if (arg.startsWith("-") && arg !== "-") return `unknown option ${arg}`;
    else a.files.push(arg);
  }
  return a;
}

function describe(result: VerifyResult, file: string): string {
  const s = result.summary;
  const lines: string[] = [];
  if (result.ok) {
    lines.push(`PASS  ${file}`);
    const bits = [
      `${s.events} event${s.events === 1 ? "" : "s"}`,
      s.sealed ? "sealed" : "not sealed",
      `${s.signed_events} signed event${s.signed_events === 1 ? "" : "s"}${s.seal_signed ? ", signed seal" : ""}`,
    ];
    if (s.scope) bits.push(`${s.scope} handoff`);
    lines.push(`      ${bits.join(", ")}`);
    if (s.handoff_id) lines.push(`      handoff: ${s.handoff_id}`);
    if (s.disclosure_label) lines.push(`      disclosure: ${s.agent_disclosed ? "" : "(agent_involved: false) "}${s.disclosure_label}`);
  } else {
    lines.push(`FAIL  ${file}`);
    for (const e of result.errors) {
      const where = e.seq === null ? "" : ` at event ${e.seq}`;
      lines.push(`      ${e.kind.toUpperCase()}${where}`);
      lines.push(`      ${e.message}`);
    }
  }
  for (const w of result.warnings) lines.push(`      note: ${w}`);
  return lines.join("\n");
}

export function main(argv: string[]): number {
  // `npx github:tekhnea/agent-thread tekhnea-verify <file>` runs this bin and passes
  // the command name "tekhnea-verify" through as the first argument. Drop it so that
  // form works too. A file literally named "tekhnea-verify" can be given as ./tekhnea-verify.
  if (argv.length > 1 && argv[0] === "tekhnea-verify") argv = argv.slice(1);
  const parsed = parseArgs(argv);
  if (typeof parsed === "string") {
    process.stderr.write(`tekhnea-verify: ${parsed}\n\n${HELP}`);
    return 2;
  }
  if (parsed.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (parsed.version) {
    process.stdout.write(VERSION + "\n");
    return 0;
  }
  if (parsed.files.length === 0) {
    process.stderr.write(`tekhnea-verify: no record file given\n\n${HELP}`);
    return 2;
  }
  if (parsed.render) return render(parsed);
  let exit = 0;
  const jsonOut: unknown[] = [];
  for (const file of parsed.files) {
    let text: string;
    try {
      text = file === "-" ? readFileSync(0, "utf8") : readFileSync(file, "utf8");
    } catch (e) {
      const msg = `cannot read ${file}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}`;
      if (parsed.json) jsonOut.push({ file, ok: false, errors: [{ seq: null, kind: "malformed", message: msg }], warnings: [] });
      else process.stderr.write(`ERROR ${msg}\n`);
      exit = 2;
      continue;
    }
    const result = verifyRecord(text, {
      ...(parsed.seal !== undefined ? { expectedSeal: parsed.seal } : {}),
      requireSeal: parsed.requireSeal,
      requireSignatures: parsed.requireSignatures,
    });
    if (!result.ok && exit === 0) exit = 1;
    if (parsed.json) jsonOut.push({ file, ...result });
    else process.stdout.write(describe(result, file) + "\n");
  }
  if (parsed.json) {
    process.stdout.write(JSON.stringify(parsed.files.length === 1 ? jsonOut[0] : jsonOut, null, 2) + "\n");
  }
  return exit;
}

process.exitCode = main(process.argv.slice(2));

function render(parsed: Args): number {
  if (parsed.files.length !== 1) {
    process.stderr.write("tekhnea-verify: --render takes exactly one record file\n");
    return 2;
  }
  if (parsed.json) {
    process.stderr.write("tekhnea-verify: --render cannot be combined with --json\n");
    return 2;
  }
  const file = parsed.files[0]!;
  let text: string;
  try {
    text = file === "-" ? readFileSync(0, "utf8") : readFileSync(file, "utf8");
  } catch (e) {
    process.stderr.write(`tekhnea-verify: cannot read ${file}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}\n`);
    return 2;
  }
  const here = dirname(fileURLToPath(import.meta.url));
  let viewer: string;
  try {
    viewer = readFileSync(join(here, "..", "..", "viewer", "index.html"), "utf8");
  } catch {
    process.stderr.write("tekhnea-verify: viewer/index.html is missing from this installation\n");
    return 2;
  }
  // The bundle is written even if the record fails verification, so both sides can see the failure.
  process.stdout.write(renderShareBundle(text, viewer));
  const result = verifyRecord(text, {
    ...(parsed.seal !== undefined ? { expectedSeal: parsed.seal } : {}),
    requireSeal: parsed.requireSeal,
    requireSignatures: parsed.requireSignatures,
  });
  if (!result.ok) {
    const e = result.errors[0]!;
    process.stderr.write(`FAIL ${file}: ${e.kind.toUpperCase()}${e.seq === null ? "" : " at event " + e.seq} (share bundle still written)\n`);
    return 1;
  }
  process.stderr.write(`PASS ${file}\n`);
  return 0;
}
