// ---- WebCrypto replacements for the node:crypto functions used by the verifier ----
const subtle = (globalThis.crypto && globalThis.crypto.subtle) || null;
const utf8 = new TextEncoder();

async function sha256Hex(data) {
  const bytes = typeof data === "string" ? utf8.encode(data) : data;
  const digest = new Uint8Array(await subtle.digest("SHA-256", bytes));
  let s = "";
  for (let i = 0; i < digest.length; i++) s += (digest[i] < 16 ? "0" : "") + digest[i].toString(16);
  return "sha256:" + s;
}

/** sha256 over the UTF-8 bytes of the canonical JSON of value. */
async function hashCanonical(value) {
  return sha256Hex(canonicalize(value));
}

function isHash(v) {
  return typeof v === "string" && /^sha256:[0-9a-f]{64}$/.test(v);
}

const B64URL = /^[A-Za-z0-9_-]+$/;

function b64urlToBytes(s) {
  let t = s.replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4 !== 0) t += "=";
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Same checks and error messages as decodePublicKey in src/crypto.ts.
function decodePublicKey(encoded) {
  if (typeof encoded !== "string" || !encoded.startsWith(PUBLIC_KEY_PREFIX)) {
    throw new Error("public key must start with 'ed25519:'");
  }
  const x = encoded.slice(PUBLIC_KEY_PREFIX.length);
  let bytes = null;
  if (B64URL.test(x)) {
    try { bytes = b64urlToBytes(x); } catch (e) { bytes = null; }
  }
  if (bytes === null || bytes.length !== 32) {
    throw new Error("public key must be 32 bytes of base64url");
  }
  return bytes;
}

function bytesToB64url(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function encodePublicKey(decoded) {
  const bytes = decoded instanceof Uint8Array ? decoded : decodePublicKey(decoded);
  if (bytes.length !== 32) throw new Error("not an Ed25519 public key");
  return PUBLIC_KEY_PREFIX + bytesToB64url(bytes);
}

let ed25519Supported = null;
async function supportsEd25519() {
  if (ed25519Supported !== null) return ed25519Supported;
  try {
    await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    ed25519Supported = true;
  } catch (e) {
    ed25519Supported = false;
  }
  return ed25519Supported;
}

async function verifyBytes(publicKey, data, signature) {
  if (typeof signature !== "string" || !B64URL.test(signature)) return false;
  let sig;
  try { sig = b64urlToBytes(signature); } catch (e) { return false; }
  if (sig.length !== 64) return false;
  let keyBytes;
  try { keyBytes = decodePublicKey(publicKey); } catch (e) { return false; }
  if (!(await supportsEd25519())) {
    const err = new Error("This browser cannot check Ed25519 signatures. Use a current browser, or check with tekhnea-verify.");
    err.code = "ed25519_unsupported";
    throw err;
  }
  try {
    const key = await subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, key, sig, data);
  } catch (e) {
    return false;
  }
}

/** Domain-separated bytes signed for an event: "tekhnea.handoff/v0 event\n" + event.hash */
function eventSigningBytes(eventHash) {
  return utf8.encode("tekhnea.handoff/v0 event\n" + eventHash);
}

/** Domain-separated bytes signed for a seal: "tekhnea.handoff/v0 seal\n" + canonical({event_count, final_hash, sealed_at, sealed_by}) */
function sealSigningBytes(seal) {
  const core = { final_hash: seal.final_hash, event_count: seal.event_count, sealed_at: seal.sealed_at };
  if (seal.sealed_by !== undefined) core.sealed_by = seal.sealed_by;
  return utf8.encode("tekhnea.handoff/v0 seal\n" + canonicalize(core));
}
