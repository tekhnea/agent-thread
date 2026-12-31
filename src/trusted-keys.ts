import { decodePublicKey, encodePublicKey } from "./crypto.js";
import type { NormalizedTrustedKey, NormalizedTrustedKeys, TrustedKeysInput } from "./types.js";

export class TrustedKeysError extends Error {
  override name = "TrustedKeysError";
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function canonicalPublicKey(value: unknown, where: string): string {
  if (typeof value !== "string") throw new TrustedKeysError(`${where} must be an ed25519: public key`);
  try {
    const encoded = encodePublicKey(decodePublicKey(value));
    if (encoded !== value) throw new Error("invalid key");
    return encoded;
  } catch {
    throw new TrustedKeysError(`${where} must be an ed25519: public key (32 bytes of base64url, no padding)`);
  }
}

function statusOf(entry: Record<string, unknown>, where: string): "active" | "retired" {
  if (entry.retired === true || entry.status === "retired") {
    if (entry.status !== undefined && entry.status !== "retired") {
      throw new TrustedKeysError(`${where}: status and retired disagree`);
    }
    return "retired";
  }
  if (entry.retired !== undefined && entry.retired !== false) {
    throw new TrustedKeysError(`${where}: retired must be true or false`);
  }
  if (entry.status === undefined || entry.status === "active") return "active";
  throw new TrustedKeysError(`${where}: status must be "active" or "retired"`);
}

function kidOf(entry: Record<string, unknown>, where: string, required: boolean): string | null {
  const kid = entry.kid ?? entry.key_id;
  if (kid === undefined) {
    if (required) throw new TrustedKeysError(`${where} needs a key id ('kid')`);
    return null;
  }
  if (typeof kid !== "string" || kid.length === 0) throw new TrustedKeysError(`${where}: kid must be a non-empty string`);
  if (entry.kid !== undefined && entry.key_id !== undefined && entry.kid !== entry.key_id) {
    throw new TrustedKeysError(`${where}: kid and key_id disagree`);
  }
  return kid;
}

function parseKeyEntry(value: unknown, where: string, requireKid: boolean): NormalizedTrustedKey {
  if (typeof value === "string") {
    if (requireKid) throw new TrustedKeysError(`${where} must be an object with kid and public_key`);
    return { kid: null, public_key: canonicalPublicKey(value, where), status: "active" };
  }
  if (!isObj(value)) throw new TrustedKeysError(`${where} must be an ed25519: public key or a key object`);
  const publicKey = value.public_key ?? value.key;
  return {
    kid: kidOf(value, where, requireKid),
    public_key: canonicalPublicKey(publicKey, where),
    status: statusOf(value, where),
  };
}

function parseIssuerKeys(value: unknown, issuer: string): NormalizedTrustedKey[] {
  const where = `trusted key for issuer ${JSON.stringify(issuer)}`;
  if (typeof value === "string") return [parseKeyEntry(value, where, false)];
  if (Array.isArray(value)) {
    if (value.length === 0) throw new TrustedKeysError(`${where} must list at least one key`);
    return value.map((entry, i) => parseKeyEntry(entry, `${where}[${i}]`, true));
  }
  if (!isObj(value)) throw new TrustedKeysError(`${where} must be an ed25519: public key, a key object, or a list of keys`);
  if (Array.isArray(value.keys)) {
    if (value.keys.length === 0) throw new TrustedKeysError(`${where} must list at least one key`);
    return value.keys.map((entry, i) => parseKeyEntry(entry, `${where}.keys[${i}]`, true));
  }
  if (value.public_key !== undefined || value.key !== undefined || value.kid !== undefined || value.key_id !== undefined) {
    return [parseKeyEntry(value, where, true)];
  }
  throw new TrustedKeysError(`${where} must be an ed25519: public key or an object with a 'keys' list`);
}

/** Parse and normalize a trusted-keys object. Throws TrustedKeysError on invalid input. */
export function normalizeTrustedKeys(input: unknown): NormalizedTrustedKeys {
  if (!isObj(input) || Object.keys(input).length === 0) {
    throw new TrustedKeysError("trusted keys must be a non-empty JSON object mapping issuer ids to keys");
  }
  const out = Object.create(null) as NormalizedTrustedKeys;
  for (const [issuer, value] of Object.entries(input)) {
    if (issuer.length === 0) throw new TrustedKeysError("trusted keys must have a non-empty issuer id");
    const keys = parseIssuerKeys(value, issuer);
    const seenKids = new Set<string>();
    const seenKeys = new Set<string>();
    for (const key of keys) {
      if (key.kid !== null) {
        if (seenKids.has(key.kid)) {
          throw new TrustedKeysError(`trusted keys for issuer ${JSON.stringify(issuer)} repeat kid ${JSON.stringify(key.kid)}`);
        }
        seenKids.add(key.kid);
      }
      if (seenKeys.has(key.public_key)) {
        throw new TrustedKeysError(`trusted keys for issuer ${JSON.stringify(issuer)} repeat the same public key`);
      }
      seenKeys.add(key.public_key);
    }
    out[issuer] = keys;
  }
  return out;
}

export function trustedKeysIssuerIds(keys: TrustedKeysInput | NormalizedTrustedKeys): string[] {
  return Object.keys(keys);
}

export function lookupTrustedKeys(
  keys: NormalizedTrustedKeys,
  issuer: string,
  kid: string | undefined,
): { keys: NormalizedTrustedKey[]; problem?: string } {
  if (!Object.prototype.hasOwnProperty.call(keys, issuer)) return { keys: [] };
  const all = keys[issuer]!;
  if (kid === undefined) return { keys: all };
  const named = all.filter((k) => k.kid !== null);
  if (named.length === 0) return { keys: all };
  const matched = named.filter((k) => k.kid === kid);
  if (matched.length === 0) {
    return { keys: [], problem: `no trusted key with kid ${JSON.stringify(kid)} for issuer ${JSON.stringify(issuer)}` };
  }
  return { keys: matched };
}
