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
export { normalizeTrustedKeys, TrustedKeysError } from "./trusted-keys.js";
export {
  renderLabel,
  labelOutboundText,
  labelOutboundEmail,
  checkOutboundLabel,
  disclosureInfo,
  disclosureMissing,
  encodeHeaderValue,
  decodeHeaderValue,
  escapeHtml,
  LabelError,
  DEFAULT_DISCLOSURE_WORDING,
  LABEL_MARKER,
  type LabelOptions,
  type LabelChannel,
  type LabelCheck,
  type RenderedLabel,
  type DisclosureInfo,
  type OutboundContent,
} from "./label.js";
export * from "./types.js";
