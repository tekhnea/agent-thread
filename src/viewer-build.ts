/**
 * Builds viewer/index.html: the self-contained shared-record viewer, with
 * viewer/verifier.js inlined. Run: npm run viewer:build
 * test/viewer.test.ts fails if viewer/index.html is out of date.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", ".."); // dist/src -> repo root

export const EMBED_PLACEHOLDER = "EMBEDDED_RECORD_PLACEHOLDER";

export function buildViewerHtml(rootDir: string = root): string {
  const template = readFileSync(join(rootDir, "viewer", "template.html"), "utf8");
  const verifier = readFileSync(join(rootDir, "viewer", "verifier.js"), "utf8");
  if (/<\/script/i.test(verifier)) throw new Error("viewer/verifier.js must not contain '<\/script'");
  const start = "/* VERIFIER_START */";
  const end = "/* VERIFIER_END */";
  const a = template.indexOf(start);
  const b = template.indexOf(end);
  if (a < 0 || b < 0) throw new Error("viewer/template.html is missing the verifier markers");
  return template.slice(0, a + start.length) + "\n" + verifier.trimEnd() + "\n" + template.slice(b);
}

/** Escape JSON so it is safe inside a <script> element. */
export function embedJson(text: string): string {
  return text.replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

/**
 * A standalone HTML file with the record embedded, openable by both sides.
 * Valid UTF-8 records are embedded as JSON text. Records that are not valid UTF-8 are
 * embedded as base64 (data-encoding="base64") so the viewer sees the original bytes
 * and reports the encoding error exactly as the CLI does.
 */
export function renderShareBundle(record: string | Uint8Array, viewerHtml: string): string {
  const close = "<" + "/script>";
  const marker = '<script type="application/json" id="embedded-record">' + EMBED_PLACEHOLDER + close;
  if (!viewerHtml.includes(marker)) throw new Error("viewer HTML is missing the embedded-record placeholder");
  let open = '<script type="application/json" id="embedded-record">';
  let payload: string;
  if (typeof record === "string") {
    payload = embedJson(record.trim());
  } else {
    let text: string | null = null;
    try {
      text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(record);
    } catch {
      text = null;
    }
    if (text !== null) {
      payload = embedJson(text.trim());
    } else {
      open = '<script type="application/octet-stream" id="embedded-record" data-encoding="base64">';
      payload = Buffer.from(record).toString("base64");
    }
  }
  return viewerHtml.replace(marker, () => open + payload + close);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const html = buildViewerHtml();
  writeFileSync(join(root, "viewer", "index.html"), html);
  process.stdout.write("wrote viewer/index.html (" + html.length + " bytes)\n");
}
