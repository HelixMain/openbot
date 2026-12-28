/** Canonical JSON, hashes and the SID profile types shared by the compiler,
 * receipt chain, grants, CARD plug-in and portable bundle. */
import { createHash, createPublicKey, generateKeyPairSync, type KeyObject, sign } from "node:crypto";

export type JsonPrimitive = string | number | boolean | null;
export type JsonArray = Array<JsonPrimitive | JsonObject | JsonArray>;
export type JsonObject = { [key: string]: JsonPrimitive | JsonObject | JsonArray };
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;

export function isPlainObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Deterministic JSON: sorted keys, compact separators, no insignificant spaces. */
export function canonicalJson(value: unknown): string {
  if (value === undefined) return "null";
  if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  if (isPlainObject(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX16 = /^[0-9a-f]{16}$/;
const SID_ID = /^sid_[a-z0-9][a-z0-9-]*$/;

export function isHex64(value: unknown): value is string {
  return typeof value === "string" && HEX64.test(value);
}

export function isHex16(value: unknown): value is string {
  return typeof value === "string" && HEX16.test(value);
}

export function isSidId(value: unknown): value is string {
  return typeof value === "string" && SID_ID.test(value);
}

export const FORBIDDEN_KEYS: readonly string[] = [
  "seed",
  "mnemonic",
  "private_key",
  "nsec",
  "secret",
  "api_key",
  "token",
  "password",
  "email",
  "phone",
] as const;

export function findForbiddenKeys(value: unknown, path = "$"): string[] {
  if (Array.isArray(value)) {
    return value.flatMap((item, index) => findForbiddenKeys(item, `${path}[${index}]`));
  }
  if (!isPlainObject(value)) return [];
  const found: string[] = [];
  for (const [key, item] of Object.entries(value)) {
    if (FORBIDDEN_KEYS.includes(key)) found.push(`${path}.${key}`);
    found.push(...findForbiddenKeys(item, `${path}.${key}`));
  }
  return found;
}

export interface SidModel {
  provider: string;
  id: string;
  revision: string | null;
}

export interface SidTool {
  name: string;
  hash: string | null;
}

export interface SidBudget {
  amount: number;
  currency: string;
  period: "run" | "session" | "day" | "month" | "year" | null;
}

export interface SidEmbodiment {
  provider: "gnm";
  headParamsHash: string | null;
  bodyParamsHash: string | null;
  expressionMap: Record<string, string> | null;
  consentRef: string | null;
}

export interface SidEscalation {
  targetSid: string | null;
  reason: string | null;
}

export interface SidProfileInput {
  id: string;
  version: number;
  name: string;
  description?: string | null;
  model: SidModel | null;
  tools: SidTool[] | null;
  grants: string[] | null;
  budget: SidBudget | null;
  memory: SidMemoryTarget | null;
  embodiment: SidEmbodiment | null;
  escalation: SidEscalation | null;
}

export interface SidProfile {
  id: string;
  version: number;
  name: string;
  description: string | null;
  model: SidModel | null;
  tools: SidTool[];
  grants: string[];
  budget: SidBudget | null;
  memory: SidMemoryTarget | null;
  embodiment: SidEmbodiment;
  escalation: SidEscalation | null;
  sourceHash: string;
}

export interface Receipt {
  index: number;
  prev: string;
  action: string;
  target: string | null;
  result: "ok" | "denied";
  createdAt: string;
  meta: Record<string, JsonValue>;
  hash: string;
  signature: string;
  publicKey: string;
}

export interface ReceiptChainInput {
  privateKey: KeyObject;
  publicKeyDer: Buffer;
  receipts?: Receipt[];
}

export interface GrantPolicy {
  grants: string[];
  escalation: SidEscalation | null;
}

export interface GrantDecision {
  allowed: boolean;
  reason: string;
  escalation: { targetSid: string; reason: string } | null;
}

export interface CardRef {
  cardId: string;
  version: number;
  recordHash: string;
  title: string;
}

export interface CardHit extends CardRef {
  score: number;
  snippet?: string;
}

export interface CardPage {
  items: CardRef[];
  nextCursor: string | null;
}

export interface CardGroundingPlugin {
  get(cardId: string, version?: number): Promise<CardRef | null>;
  search(query: string, limit?: number): Promise<CardHit[]>;
  page(cardId: string, cursor?: string): Promise<CardPage>;
  doors(cardId: string): Promise<string[]>;
  offers(cardId: string): Promise<string[]>;
}

export interface GroundedAnswer {
  text: string;
  refs: CardRef[];
  memorySlug: string | null;
  memoryValue: string | null;
}

export interface SidMemoryTarget {
  namespaceSlug: string | null;
  namespaceRoot: string | null;
  locator: string | null;
}

export interface SidMemoryEntry {
  key: string;
  value: string;
}

export interface SidMemoryRef extends SidMemoryTarget {
  exportedAt: number;
  count: number;
  entries: SidMemoryEntry[];
  payloadSha256: string;
}

export interface SidBundle {
  schema: "sid-bundle/1";
  publicKey: string;
  bundleHash: string;
  signature: string;
  sid: SidProfileInput;
  profile: SidProfile;
  memory: SidMemoryRef;
  receipts: Receipt[];
}

export interface KeyPair {
  privateKey: KeyObject;
  publicKeyDer: Buffer;
}

export function generateKeyPair(): KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const exported = publicKey.export({ format: "der", type: "spki" });
  let publicKeyDer: Buffer;
  if (typeof exported === "string") publicKeyDer = Buffer.from(exported, "base64");
  else if (Buffer.isBuffer(exported)) publicKeyDer = exported;
  else throw new Error("unexpected public key encoding");
  return { privateKey, publicKeyDer };
}

export function importPublicKey(publicKeyDer: Buffer | string): KeyObject {
  const der = typeof publicKeyDer === "string" ? Buffer.from(publicKeyDer, "base64") : publicKeyDer;
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

export function publicKeyBase64(publicKeyDer: Buffer | string): string {
  return (typeof publicKeyDer === "string" ? Buffer.from(publicKeyDer, "base64") : publicKeyDer).toString("base64");
}

export function signHash(hash: string, privateKey: KeyObject): string {
  return sign(null, Buffer.from(hash, "hex"), privateKey).toString("base64");
}
