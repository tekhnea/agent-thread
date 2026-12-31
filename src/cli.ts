#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { renderShareBundle } from "./viewer-build.js";
import { verifyRecord } from "./verify.js";
import { parseJsonStrict } from "./canonical.js";
import { isHash } from "./crypto.js";
import { normalizeTrustedKeys, TrustedKeysError } from "./trusted-keys.js";
import type { TrustedKeysInput, VerifyResult } from "./types.js";

const VERSION = "0.1.0";

const HELP = `tekhnea-verify ${VERSION} — check a Tekhnea handoff record for tampering

Usage:
  tekhnea-verify [options] <record.json> [more.json ...]

Options:
  --json                  Print the result as JSON
  --seal <sha256:...>     Expected seal final_hash, obtained independently (e.g. from the other side)
  --require-seal          Fail unless a seal is present, its hash matches, and its signature
                          verifies against a key in --trusted-keys. Requires --trusted-keys
                          or --trusted-key. --require-trusted-seal is an alias.
  --require-trusted-seal  Alias for --require-seal
  --require-signatures    Fail if any event or the seal is unsigned
  --trusted-keys <file>   Independently obtained public keys. Legacy form maps issuer
                          (participant) ids to one ed25519: key. Rotated form lists several
                          keys per issuer, each with a kid and optional status/retired marker
  --trusted-key <id=key>  Trust one independently obtained key, e.g. dana=ed25519:... (repeatable)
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
  trustedKeyFiles: string[];
  trustedKeyArgs: [string, string][];
  render: boolean;
  help: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): Args | string {
  const a: Args = {
    files: [], json: false, requireSeal: false, requireSignatures: false,
    trustedKeyFiles: [], trustedKeyArgs: [], render: false, help: false, version: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") a.json = true;
    else if (arg === "--require-seal" || arg === "--require-trusted-seal") a.requireSeal = true;
    else if (arg === "--require-signatures") a.requireSignatures = true;
    else if (arg === "--render") a.render = true;
    else if (arg === "-h" || arg === "--help") a.help = true;
    else if (arg === "-v" || arg === "--version") a.version = true;
    else if (arg === "--seal" || arg.startsWith("--seal=")) {
      const v = arg === "--seal" ? argv[++i] : arg.slice(7);
      if (!v) return "--seal needs a value";
      if (!isHash(v)) return "--seal must be sha256: followed by 64 lowercase hex characters";
      a.seal = v;
    }
    else if (arg === "--trusted-keys" || arg.startsWith("--trusted-keys=") || arg === "--trusted-key" || arg.startsWith("--trusted-key=")) {
      const eq = arg.indexOf("=");
      const name = eq === -1 ? arg : arg.slice(0, eq);
      const v = eq === -1 ? argv[++i] : arg.slice(eq + 1);
      if (!v) return name + " needs a value";
      if (name === "--trusted-keys") {
        a.trustedKeyFiles.push(v);
      } else {
        // Base64url keys contain no padding, so the last '=' separates the id from the key.
        const split = v.lastIndexOf("=");
        if (split <= 0 || split === v.length - 1) return "--trusted-key must be <participant id>=ed25519:<public key>";
        a.trustedKeyArgs.push([v.slice(0, split), v.slice(split + 1)]);
      }
    } else if (arg.startsWith("-") && arg !== "-") return `unknown option ${arg}`;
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
  for (const w of result.warnings) {
    lines.push(w.startsWith("WARNING: ") ? `      ${w}` : `      note: ${w}`);
  }
  return lines.join("\n");
}

function loadTrustedKeys(a: Args): TrustedKeysInput | undefined | string {
  if (a.trustedKeyFiles.length === 0 && a.trustedKeyArgs.length === 0) return undefined;
  const keys: TrustedKeysInput = Object.create(null) as TrustedKeysInput;
  const entries: [string, unknown][] = [];
  for (const file of a.trustedKeyFiles) {
    let bytes: Buffer;
    try {
      bytes = readFileSync(file);
    } catch (e) {
      return `cannot read trusted keys file ${file}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}`;
    }
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      return `trusted keys file ${file} is not valid UTF-8: invalid encoding`;
    }
    let data: unknown;
    try {
      data = parseJsonStrict(text);
    } catch (e) {
      return `trusted keys file ${file} is not valid JSON: ${(e as Error).message}`;
    }
    if (typeof data !== "object" || data === null || Array.isArray(data) || Object.keys(data).length === 0) {
      return `trusted keys file ${file} must be a non-empty JSON object mapping issuer ids to ed25519: public keys`;
    }
    entries.push(...Object.entries(data));
  }
  entries.push(...a.trustedKeyArgs);
  for (const [id, key] of entries) {
    if (id.length === 0) return "trusted keys must have a non-empty issuer id";
    if (Object.prototype.hasOwnProperty.call(keys, id)) {
      return `trusted key for issuer ${JSON.stringify(id)} was given more than once`;
    }
    keys[id] = key as TrustedKeysInput[string];
  }
  try {
    normalizeTrustedKeys(keys);
  } catch (e) {
    return e instanceof TrustedKeysError ? e.message : `trusted keys are invalid: ${(e as Error).message}`;
  }
  return keys;
}

const UNANCHORED_WARNING =
  "WARNING: --require-signatures was used without trusted keys. Signatures were checked only against keys inside the record: " +
  "passing shows internal consistency, not who signed it. Use --trusted-keys or --trusted-key with keys obtained independently.";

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
  const trustedKeys = loadTrustedKeys(parsed);
  if (typeof trustedKeys === "string") {
    process.stderr.write(`tekhnea-verify: ${trustedKeys}\n`);
    return 2;
  }
  if (parsed.requireSeal && trustedKeys === undefined) {
    process.stderr.write(
      "tekhnea-verify: --require-seal needs --trusted-keys or --trusted-key so the seal signature can be checked against a trusted key\n",
    );
    return 2;
  }
  if (parsed.render) return render(parsed, trustedKeys);
  let exit = 0;
  const jsonOut: unknown[] = [];
  for (const file of parsed.files) {
    let bytes: Buffer;
    try {
      bytes = file === "-" ? readFileSync(0) : readFileSync(file);
    } catch (e) {
      const msg = `cannot read ${file}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}`;
      if (parsed.json) jsonOut.push({ file, ok: false, errors: [{ seq: null, kind: "malformed", message: msg }], warnings: [] });
      else process.stderr.write(`ERROR ${msg}\n`);
      exit = 2;
      continue;
    }
    const result = verifyRecord(bytes, {
      ...(parsed.seal !== undefined ? { expectedSeal: parsed.seal } : {}),
      requireSeal: parsed.requireSeal,
      requireSignatures: parsed.requireSignatures,
      ...(trustedKeys !== undefined ? { trustedKeys } : {}),
    });
    if (parsed.requireSignatures && trustedKeys === undefined) {
      result.warnings.push(UNANCHORED_WARNING);
    } else if (trustedKeys !== undefined) {
      // Inspect a verified record to warn about signatures checked only against embedded keys.
      if (result.ok) {
        const rec = parseJsonStrict(bytes.toString("utf8").replace(/^\uFEFF/, "")) as {
          events: { actor: string; signature?: unknown }[];
          seal?: { signature?: { by: string } };
        };
        const untrusted = new Set<string>();
        for (const e of rec.events) {
          if (e.signature !== undefined && !Object.prototype.hasOwnProperty.call(trustedKeys, e.actor)) untrusted.add(e.actor);
        }
        const sealSigner = rec.seal?.signature?.by;
        if (sealSigner !== undefined && !Object.prototype.hasOwnProperty.call(trustedKeys, sealSigner)) untrusted.add(sealSigner);
        if (untrusted.size > 0) {
          result.warnings.push(
            `WARNING: no trusted key was given for ${[...untrusted].join(", ")}. ` +
              "Those signatures were checked only against keys inside the record and do not prove who signed it.",
          );
        }
      }
    }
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

function render(parsed: Args, trustedKeys: TrustedKeysInput | undefined): number {
  if (parsed.files.length !== 1) {
    process.stderr.write("tekhnea-verify: --render takes exactly one record file\n");
    return 2;
  }
  if (parsed.json) {
    process.stderr.write("tekhnea-verify: --render cannot be combined with --json\n");
    return 2;
  }
  const file = parsed.files[0]!;
  let bytes: Buffer;
  try {
    bytes = file === "-" ? readFileSync(0) : readFileSync(file);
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
  // Keep the original bytes so invalid UTF-8 is reported by the viewer exactly as the CLI reports it.
  process.stdout.write(renderShareBundle(bytes, viewer));
  const result = verifyRecord(bytes, {
    ...(parsed.seal !== undefined ? { expectedSeal: parsed.seal } : {}),
    requireSeal: parsed.requireSeal,
    requireSignatures: parsed.requireSignatures,
    ...(trustedKeys !== undefined ? { trustedKeys } : {}),
  });
  for (const w of result.warnings) {
    if (w.startsWith("WARNING: ")) process.stderr.write(w + "\n");
  }
  if (!result.ok) {
    const e = result.errors[0]!;
    process.stderr.write(`FAIL ${file}: ${e.kind.toUpperCase()}${e.seq === null ? "" : " at event " + e.seq} (share bundle still written)\n`);
    return 1;
  }
  process.stderr.write(`PASS ${file}\n`);
  return 0;
}
