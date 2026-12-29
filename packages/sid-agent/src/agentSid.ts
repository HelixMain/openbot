/**
 * OpenBot agent SID.
 *
 * Each agent gets one portable identity: an npub-shaped public id, pinned
 * model, skills, tools, grants and budget, a memory namespace, and a chain of
 * signed receipts. The private key never enters the hashed document.
 *
 * Receipt signatures are ECDSA P-256-curve secp256k1 over the receipt bytes.
 * They are not Nostr BIP-340 events. The npub is the bech32 spelling of the
 * x-only public key, which is the same shape Nostr uses for an npub.
 *
 * No package named sovereign-types exists in the local repos. Receipts use
 * the format string sovereign-receipt/0.1.
 */

import type { KeyObject } from "node:crypto";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { npubFromX } from "./bech32.ts";
import { canonicalHash, canonicalJson } from "./canonical.ts";

export const FORMAT = "openbot-agent-sid/0.1";
export const BUNDLE_FORMAT = "openbot-agent-sid-bundle/0.1";
export const RECEIPT_FORMAT = "sovereign-receipt/0.1";
export const LADDER = ["agent", "section-lead", "owner", "refuse"] as const;
export const CARD_TOOLS = ["card.get", "card.search", "card.page", "card.doors", "card.offers"] as const;

const FORBIDDEN = new Set(["seed", "mnemonic", "private_key", "nsec", "secret", "api_key", "token", "password"]);
const HEX64 = /^[0-9a-f]{64}$/;
const EMBODIMENT_KEYS = new Set(["provider", "head_params_hash", "body_params_hash", "expression_map", "consent_ref"]);

export interface ProfileInput {
  name: string;
  title: string;
  description: string;
}

export interface ModelPin {
  provider: string;
  id: string;
  revision: string | null;
}

export interface ToolPin {
  name: string;
  hash?: string | null;
}

export interface CardPage {
  id: string;
  text: string;
  doors?: string[];
  offers?: string[];
}

export interface CreateInput {
  profile: ProfileInput;
  model: ModelPin;
  skills: string[];
  tools: ToolPin[];
  grants: Record<string, "allow" | "ask" | "deny">;
  budgetCap: number;
  bornAt: string;
  card: { cardId: string; cardVersion: number; pages: CardPage[] };
  embodiment?: {
    head_params_hash?: string | null;
    body_params_hash?: string | null;
    expression_map?: Record<string, string> | null;
    consent_ref?: string | null;
  };
}

export interface Receipt {
  format: typeof RECEIPT_FORMAT;
  index: number;
  sid_id: string;
  sid_hash: string;
  prev: string;
  action: string;
  decision: "allow" | "escalate" | "deny";
  rung: string;
  detail: string;
  at: string;
  hash: string;
  signature: string;
}

export interface AgentRecord {
  document: Record<string, unknown>;
  receipts: Receipt[];
  cardPages: CardPage[];
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface TaskInput {
  tool: string;
  query: string;
  cost?: number;
  at: string;
}

export interface TaskResult {
  decision: "allow" | "escalate" | "deny";
  rung: string;
  grounded: boolean;
  text: string | null;
  receipt: Receipt;
}

function forbiddenKeys(value: unknown, path = "$"): string[] {
  if (Array.isArray(value)) return value.flatMap((item, index) => forbiddenKeys(item, `${path}[${index}]`));
  if (value && typeof value === "object") {
    const found: string[] = [];
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN.has(key)) found.push(`${path}.${key}`);
      found.push(...forbiddenKeys(item, `${path}.${key}`));
    }
    return found;
  }
  return [];
}

function sha16(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex").slice(0, 16);
}

function embodimentOf(input: CreateInput["embodiment"]): Record<string, unknown> {
  const source = (input ?? {}) as Record<string, unknown>;
  const extra = Object.keys(source)
    .filter((key) => !EMBODIMENT_KEYS.has(key))
    .sort();
  if (extra.length) throw new Error(`embodiment has unknown keys ${extra.join(",")}`);
  if ("provider" in source && source.provider !== "gnm") throw new Error('embodiment.provider must be "gnm"');
  for (const key of ["head_params_hash", "body_params_hash"] as const) {
    const value = source[key];
    if (value == null) continue;
    if (typeof value === "object") {
      throw new Error(`embodiment.${key} must be a 64-hex hash or null, not a raw param payload`);
    }
    if (typeof value !== "string" || !HEX64.test(value)) throw new Error(`embodiment.${key} must be 64-hex or null`);
  }
  const expression = source.expression_map;
  if (expression != null) {
    if (typeof expression !== "object" || Array.isArray(expression) || Object.keys(expression).length === 0) {
      throw new Error("embodiment.expression_map must be null or a non-empty object");
    }
    for (const [label, param] of Object.entries(expression)) {
      if (!label) throw new Error("embodiment.expression_map labels must be non-empty strings");
      if (param !== null && typeof param === "object") {
        throw new Error(`embodiment.expression_map.${label} must be a parameter name, not a raw param payload`);
      }
      if (typeof param !== "string" || !param) {
        throw new Error(`embodiment.expression_map.${label} must be a non-empty parameter name`);
      }
    }
  }
  const consent = source.consent_ref;
  if (consent != null && (typeof consent !== "string" || !consent)) {
    throw new Error("embodiment.consent_ref must be a non-empty string or null");
  }
  const gated = source.head_params_hash != null || source.body_params_hash != null || expression != null;
  if (gated && (typeof consent !== "string" || !consent)) {
    throw new Error("consent_ref is required before a non-null embodiment value");
  }
  return {
    provider: "gnm",
    head_params_hash: (source.head_params_hash as string | null | undefined) ?? null,
    body_params_hash: (source.body_params_hash as string | null | undefined) ?? null,
    expression_map: (expression as Record<string, string> | null | undefined) ?? null,
    consent_ref: (consent as string | null | undefined) ?? null,
  };
}

function publicJwk(publicKey: KeyObject): Record<string, string> {
  const jwk = publicKey.export({ format: "jwk" }) as { kty: string; crv: string; x: string; y: string };
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
}

function xOnly(jwk: Record<string, string>): Uint8Array {
  const pad = jwk.x.length % 4 === 0 ? "" : "=".repeat(4 - (jwk.x.length % 4));
  const buf = Buffer.from(jwk.x.replace(/-/g, "+").replace(/_/g, "/") + pad, "base64");
  if (buf.length !== 32) throw new Error("public key x is not 32 bytes");
  return buf;
}

function stamp(document: Record<string, unknown>): Record<string, unknown> {
  const next = { ...document };
  next.hash = canonicalHash(next);
  return next;
}

function receipt(args: Omit<Receipt, "format" | "hash" | "signature">, privateKeyPem: string): Receipt {
  const body = { format: RECEIPT_FORMAT, ...args };
  const encoded = canonicalJson(body);
  const hash = createHash("sha256").update(encoded, "utf8").digest("hex");
  const signature = sign("sha256", Buffer.from(encoded, "utf8"), createPrivateKey(privateKeyPem)).toString("base64");
  return { ...body, hash, signature };
}

export function verifyReceipt(item: Receipt, publicKeyPem: string): string[] {
  const errors: string[] = [];
  const { hash, signature, ...body } = item;
  const encoded = canonicalJson(body);
  const expect = createHash("sha256").update(encoded, "utf8").digest("hex");
  if (expect !== hash) errors.push("receipt hash mismatch");
  const ok = verify(
    "sha256",
    Buffer.from(encoded, "utf8"),
    createPublicKey(publicKeyPem),
    Buffer.from(signature, "base64"),
  );
  if (!ok) errors.push("receipt signature mismatch");
  return errors;
}

export function verifyChain(receipts: Receipt[], publicKeyPem: string, documentHash: string): string[] {
  const errors: string[] = [];
  if (receipts.length === 0) return ["receipt chain is empty"];
  receipts.forEach((item, index) => {
    errors.push(...verifyReceipt(item, publicKeyPem));
    if (item.index !== index) errors.push(`receipt ${index} index mismatch`);
    const prev = index === 0 ? "none" : receipts[index - 1]!.hash;
    if (item.prev !== prev) errors.push(`receipt ${index} prev mismatch`);
  });
  if (receipts[receipts.length - 1]!.sid_hash !== documentHash) errors.push("last receipt does not match the document");
  return errors;
}

export function createAgentSid(input: CreateInput): AgentRecord {
  const blocked = forbiddenKeys(input);
  if (blocked.length) throw new Error(`forbidden key ${blocked[0]}`);
  if (!input.profile.name.trim() || !input.profile.description.trim()) {
    throw new Error("profile name and description are required");
  }
  if (!Number.isInteger(input.budgetCap) || input.budgetCap < 0)
    throw new Error("budgetCap must be a non-negative integer");

  const pair = generateKeyPairSync("ec", { namedCurve: "secp256k1" }, { modulusLength: 2048 });
  const jwk = publicJwk(pair.publicKey);
  const npub = npubFromX(xOnly(jwk));
  const id = `sid_${sha16(npub)}`;
  const ns = sha16(`ns:${npub}`);
  const pagesHash = canonicalHash({ pages: input.card.pages });
  const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();

  const document = stamp({
    format: FORMAT,
    id,
    npub,
    public_jwk: jwk,
    profile: {
      name: input.profile.name,
      title: input.profile.title,
      description: input.profile.description,
    },
    pins: {
      model: input.model,
      skills: input.skills,
      tools: input.tools,
      grants: input.grants,
      budget: { cap: input.budgetCap, spent: 0 },
    },
    memory: {
      slug: `mem/sid/${ns}`,
      ns_id: ns,
      namespace_root: null,
      entries: [],
    },
    embodiment: embodimentOf(input.embodiment),
    card: {
      card_id: input.card.cardId,
      card_version: input.card.cardVersion,
      card_record_hash: pagesHash,
    },
    escalation: { ladder: [...LADDER], rung: 0, target_sid: null, reason: null },
    authority: { ceiling: "agent", may_not: ["publish", "spend", "signup"] },
    born_at: input.bornAt,
  });

  const first = receipt(
    {
      index: 0,
      sid_id: id,
      sid_hash: document.hash as string,
      prev: "none",
      action: "create",
      decision: "allow",
      rung: "agent",
      detail: "birth",
      at: input.bornAt,
    },
    privateKeyPem,
  );
  return { document, receipts: [first], cardPages: input.card.pages, publicKeyPem, privateKeyPem };
}

function cardRead(tool: string, query: string, pages: CardPage[]): { grounded: boolean; text: string | null } {
  const needle = query.toLowerCase();
  const hit =
    pages.find((page) => page.id === query) ||
    pages.find((page) => page.text.toLowerCase().includes(needle) || page.id.toLowerCase() === needle);
  if (!hit) return { grounded: false, text: null };
  if (tool === "card.doors") return { grounded: true, text: canonicalJson(hit.doors ?? []) };
  if (tool === "card.offers") return { grounded: true, text: canonicalJson(hit.offers ?? []) };
  if (tool === "card.get" && hit.id !== query) return { grounded: false, text: null };
  return { grounded: true, text: hit.text };
}

export function runTask(record: AgentRecord, task: TaskInput): TaskResult {
  const pins = record.document.pins as {
    grants: Record<string, "allow" | "ask" | "deny">;
    budget: { cap: number; spent: number };
  };
  const escalation = record.document.escalation as { rung: number; ladder: string[] };
  const grant = pins.grants[task.tool] ?? "deny";
  const cost = task.cost ?? 0;
  let decision: TaskResult["decision"] = "deny";
  let rung = escalation.ladder[escalation.rung] ?? "refuse";
  let grounded = false;
  let text: string | null = null;
  let detail = "denied";

  if (grant === "allow" && pins.budget.spent + cost <= pins.budget.cap) {
    decision = "allow";
    rung = "agent";
    if ((CARD_TOOLS as readonly string[]).includes(task.tool)) {
      const read = cardRead(task.tool, task.query, record.cardPages);
      grounded = read.grounded;
      text = read.text;
      detail = grounded ? "card" : "not-in-card";
    } else {
      detail = "tool";
    }
    if (grounded && text !== null) {
      const memory = record.document.memory as {
        entries: { key: string; value: string }[];
        namespace_root: string | null;
      };
      memory.entries = [...memory.entries, { key: task.query, value: text }];
      memory.namespace_root = canonicalHash({ entries: memory.entries });
    }
    pins.budget.spent += cost;
    escalation.rung = 0;
    record.document = stamp(record.document);
  } else if (grant === "ask" && escalation.rung < LADDER.length - 1) {
    escalation.rung += 1;
    rung = escalation.ladder[escalation.rung] ?? "refuse";
    decision = rung === "refuse" ? "deny" : "escalate";
    detail = `${decision}:${rung}`;
    record.document = stamp(record.document);
  } else {
    decision = "deny";
    rung = grant === "deny" ? "refuse" : "refuse";
    detail = pins.budget.spent + cost > pins.budget.cap ? "budget" : "deny";
    escalation.rung = LADDER.length - 1;
    record.document = stamp(record.document);
  }

  const item = receipt(
    {
      index: record.receipts.length,
      sid_id: record.document.id as string,
      sid_hash: record.document.hash as string,
      prev: record.receipts[record.receipts.length - 1]!.hash,
      action: `task:${task.tool}`,
      decision,
      rung,
      detail,
      at: task.at,
    },
    record.privateKeyPem,
  );
  record.receipts.push(item);
  return { decision, rung, grounded, text, receipt: item };
}

export interface Bundle {
  format: typeof BUNDLE_FORMAT;
  document: Record<string, unknown>;
  receipts: Receipt[];
  card_pages: CardPage[];
  public_key_pem: string;
  bundle_hash: string;
  secrets?: { pkcs8_pem: string };
}

export function exportBundle(record: AgentRecord, includeSecrets = true): Bundle {
  const publicPart = {
    format: BUNDLE_FORMAT,
    document: record.document,
    receipts: record.receipts,
    card_pages: record.cardPages,
    public_key_pem: record.publicKeyPem,
  };
  const bundle: Bundle = { ...publicPart, bundle_hash: canonicalHash(publicPart) };
  if (includeSecrets) bundle.secrets = { pkcs8_pem: record.privateKeyPem };
  return bundle;
}

export function importBundle(bundle: Bundle): AgentRecord {
  const errors: string[] = [];
  if (bundle.format !== BUNDLE_FORMAT) errors.push("bundle format");
  const publicPart = {
    format: bundle.format,
    document: bundle.document,
    receipts: bundle.receipts,
    card_pages: bundle.card_pages,
    public_key_pem: bundle.public_key_pem,
  };
  if (canonicalHash(publicPart) !== bundle.bundle_hash) errors.push("bundle hash mismatch");
  const documentHash = bundle.document.hash as string;
  if (canonicalHash(bundle.document) !== documentHash) errors.push("document hash mismatch");
  if (
    canonicalHash({ pages: bundle.card_pages }) !==
    (bundle.document.card as { card_record_hash: string }).card_record_hash
  ) {
    errors.push("card hash mismatch");
  }
  const blocked = forbiddenKeys(bundle.document);
  if (blocked.length) errors.push(`forbidden key ${blocked[0]}`);
  errors.push(...verifyChain(bundle.receipts, bundle.public_key_pem, documentHash));
  if (errors.length) throw new Error(errors.join("; "));
  const memory = bundle.document.memory as { namespace_root: string | null; entries: unknown[] };
  if (memory.entries.length === 0) {
    if (memory.namespace_root !== null) throw new Error("empty memory must keep a null namespace root");
  } else if (memory.namespace_root !== canonicalHash({ entries: memory.entries })) {
    throw new Error("memory slice hash mismatch");
  }
  return {
    document: bundle.document,
    receipts: bundle.receipts,
    cardPages: bundle.card_pages,
    publicKeyPem: bundle.public_key_pem,
    privateKeyPem: bundle.secrets?.pkcs8_pem ?? "",
  };
}
