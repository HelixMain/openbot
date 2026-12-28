/** Portable SID bundle: profile + memory ref + receipts, hash-sealed and
 * Ed25519-signed. Verification is read-only; the memory slice itself is
 * restored separately through minipae's signed export. */
import { createPublicKey, type KeyObject, verify } from "node:crypto";
import { ReceiptChain } from "./sid-layer";
import {
  canonicalJson,
  isHex64,
  publicKeyBase64,
  type Receipt,
  type SidBundle,
  type SidMemoryEntry,
  type SidMemoryRef,
  type SidProfile,
  type SidProfileInput,
  sha256Hex,
  signHash,
} from "./types";

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export class SidBundleError extends Error {
  constructor(readonly errors: string[]) {
    super(`invalid SID bundle: ${errors.join("; ")}`);
    this.name = "SidBundleError";
  }
}

export interface SidBundleInput {
  sid: SidProfileInput;
  profile: SidProfile;
  memory: SidMemoryRef;
  receipts: Receipt[];
}

const NS_ROOT = /^mem\/sid\/[0-9a-f]{16}$/;

function sortedEntries(entries: readonly SidMemoryEntry[]): SidMemoryEntry[] {
  return entries.map((entry) => ({ key: entry.key, value: entry.value })).sort((a, b) => a.key.localeCompare(b.key));
}

/** SHA-256 of canonical `{entries:[{key,value}]}` or null when empty. */
export function memoryRoot(entries: readonly SidMemoryEntry[]): string | null {
  const sorted = sortedEntries(entries);
  if (sorted.length === 0) return null;
  return sha256Hex(canonicalJson({ entries: sorted }));
}

function normalizeMemory(input: SidMemoryRef): SidMemoryRef {
  const errors: string[] = [];
  const entries = sortedEntries(input.entries);
  if (input.count !== entries.length) errors.push("memory.count must equal entries.length");
  if (input.namespaceSlug === null || !NS_ROOT.test(input.namespaceSlug)) {
    errors.push("memory.namespaceSlug must be mem/sid/<16-hex>");
  }
  if (input.locator === null || !input.locator.startsWith("sidmem/v1:")) {
    errors.push("memory.locator must be a sidmem/v1 sealed locator");
  }
  if (!isHex64(input.payloadSha256)) errors.push("memory.payloadSha256 must be 64-hex");
  if (!Number.isInteger(input.exportedAt)) errors.push("memory.exportedAt must be an integer");
  const root = memoryRoot(entries);
  if (input.namespaceRoot !== root) errors.push("memory.namespaceRoot does not match entries");
  if (errors.length) throw new SidBundleError(errors);
  return { ...input, entries, count: entries.length, namespaceRoot: root };
}

export function buildSidBundle(input: SidBundleInput, privateKey: KeyObject, publicKeyDer: Buffer): SidBundle {
  const memory = normalizeMemory(input.memory);
  const publicKey = publicKeyBase64(publicKeyDer);
  const payload = {
    schema: "sid-bundle/1" as const,
    sid: input.sid,
    profile: input.profile,
    memory,
    receipts: input.receipts,
  };
  const bundleHash = sha256Hex(canonicalJson(payload));
  return {
    schema: "sid-bundle/1",
    publicKey,
    bundleHash,
    signature: signHash(bundleHash, privateKey),
    sid: input.sid,
    profile: input.profile,
    memory,
    receipts: input.receipts,
  };
}

export function verifySidBundle(bundle: SidBundle, expectedPublicKey?: string): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (bundle.schema !== "sid-bundle/1") errors.push("schema must be sid-bundle/1");
  if (!/^[0-9a-f]{64}$/.test(bundle.bundleHash)) errors.push("bundleHash must be 64-hex");
  if (expectedPublicKey && bundle.publicKey !== expectedPublicKey) {
    errors.push("bundle public key does not match the expected identity");
  }
  if (bundle.memory.namespaceSlug === null || !NS_ROOT.test(bundle.memory.namespaceSlug)) {
    errors.push("memory.namespaceSlug must be mem/sid/<16-hex>");
  }
  if (bundle.memory.locator === null || !bundle.memory.locator.startsWith("sidmem/v1:")) {
    errors.push("memory.locator must be a sidmem/v1 sealed locator");
  }
  if (!Number.isInteger(bundle.memory.count) || bundle.memory.count < 0) {
    errors.push("memory.count must be a non-negative integer");
  }
  if (!Array.isArray(bundle.memory.entries) || bundle.memory.entries.length !== bundle.memory.count) {
    errors.push("memory.entries must be an array with the same length as count");
  }
  const root = memoryRoot(bundle.memory.entries ?? []);
  if (root === null) {
    if (bundle.memory.namespaceRoot !== null) {
      errors.push("empty memory must have a null namespaceRoot");
    }
  } else if (bundle.memory.namespaceRoot !== root) {
    errors.push("memory.namespaceRoot does not match entries");
  }
  if (!isHex64(bundle.memory.payloadSha256)) {
    errors.push("memory.payloadSha256 must be 64-hex");
  }
  if (!Number.isInteger(bundle.memory.exportedAt)) {
    errors.push("memory.exportedAt must be an integer");
  }
  if (bundle.profile.id !== bundle.sid.id) errors.push("profile.id and sid.id differ");
  if (bundle.profile.version !== bundle.sid.version) errors.push("profile.version and sid.version differ");

  const payload = {
    schema: "sid-bundle/1",
    sid: bundle.sid,
    profile: bundle.profile,
    memory: bundle.memory,
    receipts: bundle.receipts,
  };
  const recomputed = sha256Hex(canonicalJson(payload));
  if (recomputed !== bundle.bundleHash) errors.push("bundleHash mismatch");

  try {
    const key = createPublicKey({
      key: Buffer.from(bundle.publicKey, "base64"),
      format: "der",
      type: "spki",
    });
    const ok = verify(null, Buffer.from(bundle.bundleHash, "hex"), key, Buffer.from(bundle.signature, "base64"));
    if (!ok) errors.push("bundle signature invalid");
  } catch (error) {
    errors.push(`unusable public key or signature (${errorMessage(error)})`);
  }

  const receipts = ReceiptChain.verifyReceipts(bundle.receipts, bundle.publicKey);
  if (!receipts.ok) errors.push(...receipts.errors);

  return { ok: errors.length === 0, errors };
}

export function importSidBundle(
  bundle: SidBundle,
  expectedPublicKey?: string,
): { sid: SidProfileInput; profile: SidProfile; memory: SidMemoryRef; receipts: Receipt[] } {
  const result = verifySidBundle(bundle, expectedPublicKey);
  if (!result.ok) throw new SidBundleError(result.errors);
  return {
    sid: bundle.sid,
    profile: bundle.profile,
    memory: bundle.memory,
    receipts: bundle.receipts,
  };
}
