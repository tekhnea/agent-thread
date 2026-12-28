export { canonicalize, parseJsonStrict, CanonicalizationError } from "./canonical.js";
export {
  generateActorKeyPair,
  publicKeyOf,
  hashCanonical,
  type ActorKeyPair,
  type PrivateKeyInput,
} from "./crypto.js";
export {
  createRecord,
  appendEvent,
  sealRecord,
  headerHash,
  computeEventHash,
  effectiveScope,
  defaultDisclosure,
  RecordError,
  type CreateRecordInput,
  type AppendEventInput,
  type SignOptions,
  type SealOptions,
} from "./record.js";
export { verifyRecord } from "./verify.js";
export * from "./types.js";
