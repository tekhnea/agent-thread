import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as edSign,
  verify as edVerify,
  type KeyObject,
} from "node:crypto";
import { canonicalize } from "./canonical.js";

export const PUBLIC_KEY_PREFIX = "ed25519:";

export function sha256Hex(data: string | Uint8Array): string {
  return "sha256:" + createHash("sha256").update(data).digest("hex");
}

/** sha256 over the UTF-8 bytes of the canonical JSON of `value`. */
export function hashCanonical(value: unknown): string {
  return sha256Hex(canonicalize(value));
}

export function isHash(v: unknown): v is string {
  return typeof v === "string" && /^sha256:[0-9a-f]{64}$/.test(v);
}

const B64URL = /^[A-Za-z0-9_-]+$/;

export function encodePublicKey(key: KeyObject): string {
  const jwk = key.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) throw new Error("not an Ed25519 public key");
  return PUBLIC_KEY_PREFIX + jwk.x;
}

export function decodePublicKey(encoded: string): KeyObject {
  if (typeof encoded !== "string" || !encoded.startsWith(PUBLIC_KEY_PREFIX)) {
    throw new Error("public key must start with 'ed25519:'");
  }
  const x = encoded.slice(PUBLIC_KEY_PREFIX.length);
  if (!B64URL.test(x) || Buffer.from(x, "base64url").length !== 32) {
    throw new Error("public key must be 32 bytes of base64url");
  }
  return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" });
}

export type PrivateKeyInput = KeyObject | string;

export function toPrivateKey(key: PrivateKeyInput): KeyObject {
  const k = typeof key === "string" ? createPrivateKey(key) : key;
  if (k.asymmetricKeyType !== "ed25519") throw new Error("private key must be Ed25519");
  return k;
}

export interface ActorKeyPair {
  /** PKCS#8 PEM. Keep secret. */
  privateKeyPem: string;
  /** "ed25519:" + base64url public key, as stored in the record header. */
  publicKey: string;
}

/** Generate an Ed25519 key pair for a participant. */
export function generateActorKeyPair(): ActorKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
    publicKey: encodePublicKey(publicKey),
  };
}

/** Public key ("ed25519:...") that corresponds to a private key. */
export function publicKeyOf(privateKey: PrivateKeyInput): string {
  return encodePublicKey(createPublicKey(toPrivateKey(privateKey)));
}

export function signBytes(privateKey: PrivateKeyInput, data: Uint8Array): string {
  return edSign(null, data, toPrivateKey(privateKey)).toString("base64url");
}

export function verifyBytes(publicKey: string, data: Uint8Array, signature: string): boolean {
  if (typeof signature !== "string" || !B64URL.test(signature)) return false;
  const sig = Buffer.from(signature, "base64url");
  if (sig.length !== 64) return false;
  let key: KeyObject;
  try {
    key = decodePublicKey(publicKey);
  } catch {
    return false;
  }
  try {
    return edVerify(null, data, key, sig);
  } catch {
    return false;
  }
}

/** Domain-separated bytes signed for an event: "tekhnea.handoff/v0 event\n" + event.hash */
export function eventSigningBytes(eventHash: string): Uint8Array {
  return Buffer.from("tekhnea.handoff/v0 event\n" + eventHash, "utf8");
}

/** Domain-separated bytes signed for a seal: "tekhnea.handoff/v0 seal\n" + canonical({event_count, final_hash, sealed_at, sealed_by}) */
export function sealSigningBytes(seal: { final_hash: string; event_count: number; sealed_at: string; sealed_by?: string }): Uint8Array {
  const core: Record<string, unknown> = {
    final_hash: seal.final_hash,
    event_count: seal.event_count,
    sealed_at: seal.sealed_at,
  };
  if (seal.sealed_by !== undefined) core.sealed_by = seal.sealed_by;
  return Buffer.from("tekhnea.handoff/v0 seal\n" + canonicalize(core), "utf8");
}
