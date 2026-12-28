/** SID profile compiler, signed hash-chained receipts, grants/escalation,
 * and the CARD grounding plug-in. */
import { createPublicKey, type KeyObject, verify } from "node:crypto";
import {
  type CardGroundingPlugin,
  type CardRef,
  canonicalJson,
  findForbiddenKeys,
  type GrantDecision,
  type GrantPolicy,
  isHex64,
  isPlainObject,
  isSidId,
  type JsonValue,
  type Receipt,
  type ReceiptChainInput,
  type SidEmbodiment,
  type SidEscalation,
  type SidModel,
  type SidProfile,
  type SidTool,
  sha256Hex,
  signHash,
} from "./types";

type BudgetPeriod = NonNullable<SidProfile["budget"]>["period"];

function parsePeriod(value: string | null): BudgetPeriod | null {
  if (value === null) return null;
  switch (value) {
    case "run":
    case "session":
    case "day":
    case "month":
    case "year":
      return value;
    default:
      throw new Error(`budget.period must be one of run, session, day, month, year or null`);
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function requiredString(value: unknown, path: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${path} must be a non-empty string`);
  }
  return value.trim();
}

function optionalString(value: unknown, path: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw new Error(`${path} must be a string or null`);
  return value;
}

function compileModel(value: unknown): SidModel | null {
  if (value === null || value === undefined) return null;
  if (!isPlainObject(value)) throw new Error("model must be an object or null");
  const provider = requiredString(value.provider, "model.provider");
  const id = requiredString(value.id, "model.id");
  const revision = optionalString(value.revision, "model.revision");
  const extra = Object.keys(value).filter((key) => !["provider", "id", "revision"].includes(key));
  if (extra.length) throw new Error(`model has unknown fields: ${extra.join(", ")}`);
  return { provider, id, revision };
}

function compileTools(value: unknown): SidTool[] | null {
  if (value === null || value === undefined) return null;
  if (!Array.isArray(value)) throw new Error("tools must be an array or null");
  const tools: SidTool[] = [];
  const seen = new Set<string>();
  value.forEach((item, index) => {
    if (!isPlainObject(item)) throw new Error(`tools[${index}] must be an object`);
    const name = requiredString(item.name, `tools[${index}].name`);
    if (seen.has(name)) throw new Error(`duplicate tool name: ${name}`);
    seen.add(name);
    const hash = optionalString(item.hash, `tools[${index}].hash`);
    if (hash !== null && !isHex64(hash)) throw new Error(`tools[${index}].hash must be 64-hex or null`);
    tools.push({ name, hash });
  });
  return tools;
}

function compileGrants(value: unknown): string[] | null {
  if (value === null || value === undefined) return null;
  if (!Array.isArray(value)) throw new Error("grants must be an array or null");
  const grants: string[] = [];
  const seen = new Set<string>();
  value.forEach((item, index) => {
    const grant = requiredString(item, `grants[${index}]`);
    if (seen.has(grant)) throw new Error(`duplicate grant: ${grant}`);
    seen.add(grant);
    grants.push(grant);
  });
  return grants;
}

function compileBudget(value: unknown): SidProfile["budget"] {
  if (value === null || value === undefined) return null;
  if (!isPlainObject(value)) throw new Error("budget must be an object or null");
  const amount = value.amount;
  if (typeof amount !== "number" || !Number.isFinite(amount) || amount <= 0) {
    throw new Error("budget.amount must be a positive finite number");
  }
  const currency = requiredString(value.currency, "budget.currency");
  if (!/^[A-Z]{3}$/.test(currency)) throw new Error("budget.currency must be a 3-letter ISO code");
  const extra = Object.keys(value).filter((key) => !["amount", "currency", "period"].includes(key));
  if (extra.length) throw new Error(`budget has unknown fields: ${extra.join(", ")}`);
  const period = parsePeriod(optionalString(value.period, "budget.period"));
  return { amount, currency, period };
}

function compileMemory(value: unknown): SidProfile["memory"] {
  if (value === null || value === undefined) return null;
  if (!isPlainObject(value)) throw new Error("memory must be an object or null");
  const namespaceSlug = optionalString(value.namespaceSlug, "memory.namespaceSlug");
  const namespaceRoot = optionalString(value.namespaceRoot, "memory.namespaceRoot");
  const locator = optionalString(value.locator, "memory.locator");
  if (namespaceSlug === null || locator === null) {
    throw new Error("memory.namespaceSlug/locator are required");
  }
  if (!/^mem\/sid\/[0-9a-f]{16}$/.test(namespaceSlug)) {
    throw new Error("memory.namespaceSlug must be mem/sid/<16-hex>");
  }
  if (namespaceRoot !== null && !isHex64(namespaceRoot)) {
    throw new Error("memory.namespaceRoot must be 64-hex or null while empty");
  }
  const extra = Object.keys(value).filter((key) => !["namespaceSlug", "namespaceRoot", "locator"].includes(key));
  if (extra.length) throw new Error(`memory has unknown fields: ${extra.join(", ")}`);
  return { namespaceSlug, namespaceRoot, locator };
}

function compileEmbodiment(value: unknown): SidEmbodiment {
  if (value === null || value === undefined) {
    return {
      provider: "gnm",
      headParamsHash: null,
      bodyParamsHash: null,
      expressionMap: null,
      consentRef: null,
    };
  }
  if (!isPlainObject(value)) throw new Error("embodiment must be an object or null");
  if (value.provider !== "gnm") throw new Error('embodiment.provider must be "gnm"');
  const headParamsHash = optionalString(value.headParamsHash, "embodiment.headParamsHash");
  const bodyParamsHash = optionalString(value.bodyParamsHash, "embodiment.bodyParamsHash");
  if (headParamsHash !== null && !isHex64(headParamsHash)) {
    throw new Error("embodiment.headParamsHash must be 64-hex or null");
  }
  if (bodyParamsHash !== null && !isHex64(bodyParamsHash)) {
    throw new Error("embodiment.bodyParamsHash must be 64-hex or null");
  }
  let expressionMap: Record<string, string> | null = null;
  if (value.expressionMap !== null && value.expressionMap !== undefined) {
    if (!isPlainObject(value.expressionMap) || Object.keys(value.expressionMap).length === 0) {
      throw new Error("embodiment.expressionMap must be null or a non-empty object");
    }
    expressionMap = {};
    for (const [label, param] of Object.entries(value.expressionMap)) {
      if (typeof label !== "string" || label === "") throw new Error("embodiment expression labels must be non-empty");
      if (typeof param !== "string" || param === "") {
        throw new Error("embodiment expression values must be parameter names");
      }
      expressionMap[label] = param;
    }
  }
  const consentRef = optionalString(value.consentRef, "embodiment.consentRef");
  const gated = headParamsHash !== null || bodyParamsHash !== null || expressionMap !== null;
  if (gated && !consentRef) {
    throw new Error("embodiment.consentRef is required before non-null embodiment values");
  }
  const extra = Object.keys(value).filter(
    (key) => !["provider", "headParamsHash", "bodyParamsHash", "expressionMap", "consentRef"].includes(key),
  );
  if (extra.length) throw new Error(`embodiment has unknown fields: ${extra.join(", ")}`);
  return { provider: "gnm", headParamsHash, bodyParamsHash, expressionMap, consentRef };
}

function compileEscalation(value: unknown): SidEscalation | null {
  if (value === null || value === undefined) return null;
  if (!isPlainObject(value)) throw new Error("escalation must be an object or null");
  const targetSid = optionalString(value.targetSid, "escalation.targetSid");
  if (targetSid !== null && !isSidId(targetSid)) {
    throw new Error("escalation.targetSid must be a sid_<slug> id or null");
  }
  const reason = optionalString(value.reason, "escalation.reason");
  const extra = Object.keys(value).filter((key) => !["targetSid", "reason"].includes(key));
  if (extra.length) throw new Error(`escalation has unknown fields: ${extra.join(", ")}`);
  return { targetSid, reason };
}

export function compileSidProfile(input: unknown): SidProfile {
  if (!isPlainObject(input)) throw new Error("SID profile must be an object");
  const forbidden = findForbiddenKeys(input);
  if (forbidden.length) throw new Error(`forbidden secret field(s): ${forbidden.join(", ")}`);

  const id = isSidId(input.id)
    ? input.id
    : (() => {
        throw new Error("id must be sid_<slug>");
      })();
  const version = input.version;
  if (typeof version !== "number" || !Number.isInteger(version) || version < 1) {
    throw new Error("version must be a positive integer");
  }
  const name = requiredString(input.name, "name");
  const description = optionalString(input.description, "description");
  const model = compileModel(input.model);
  const tools = compileTools(input.tools);
  const grants = compileGrants(input.grants);
  const budget = compileBudget(input.budget);
  const memory = compileMemory(input.memory);
  const embodiment = compileEmbodiment(input.embodiment);
  const escalation = compileEscalation(input.escalation);

  return {
    id,
    version,
    name,
    description,
    model,
    tools: tools ?? [],
    grants: grants ?? [],
    budget,
    memory,
    embodiment,
    escalation,
    sourceHash: sha256Hex(canonicalJson(input)),
  };
}

export class ReceiptChain {
  readonly #privateKey: KeyObject;
  readonly #publicKeyDer: Buffer;
  #items: Receipt[];

  constructor(input: ReceiptChainInput) {
    this.#privateKey = input.privateKey;
    this.#publicKeyDer = input.publicKeyDer;
    this.#items = input.receipts ? [...input.receipts] : [];
  }

  get items(): readonly Receipt[] {
    return this.#items;
  }

  get publicKeyBase64(): string {
    return this.#publicKeyDer.toString("base64");
  }

  static hash(
    receipt: Pick<Receipt, "index" | "prev" | "action" | "target" | "result" | "createdAt" | "meta">,
  ): string {
    return sha256Hex(canonicalJson(receipt));
  }

  append(
    action: string,
    target: string | null = null,
    result: "ok" | "denied" = "ok",
    meta: Record<string, JsonValue> = {},
  ): Receipt {
    if (!action || action.trim() === "") throw new Error("receipt action must be non-empty");
    if (!isPlainObject(meta)) throw new Error("receipt meta must be an object");
    const last = this.#items[this.#items.length - 1];
    const base = {
      index: last ? last.index + 1 : 0,
      prev: last ? last.hash : "none",
      action,
      target,
      result,
      createdAt: new Date().toISOString(),
      meta,
    };
    const hash = ReceiptChain.hash(base);
    const receipt: Receipt = {
      ...base,
      hash,
      signature: signHash(hash, this.#privateKey),
      publicKey: this.publicKeyBase64,
    };
    this.#items.push(receipt);
    return receipt;
  }

  static verifyReceipts(receipts: readonly Receipt[], publicKeyBase64: string): { ok: boolean; errors: string[] } {
    const errors: string[] = [];
    let previous: string | null = null;
    receipts.forEach((receipt, index) => {
      if (receipt.index !== index) errors.push(`receipt ${index}: non-sequential index`);
      if (receipt.prev !== (previous ?? "none")) errors.push(`receipt ${receipt.index}: broken prev link`);
      if (receipt.publicKey !== publicKeyBase64) errors.push(`receipt ${receipt.index}: wrong public key`);
      const expected = ReceiptChain.hash({
        index: receipt.index,
        prev: receipt.prev,
        action: receipt.action,
        target: receipt.target,
        result: receipt.result,
        createdAt: receipt.createdAt,
        meta: receipt.meta,
      });
      if (expected !== receipt.hash) errors.push(`receipt ${receipt.index}: hash mismatch`);
      try {
        const key = createPublicKey({
          key: Buffer.from(receipt.publicKey, "base64"),
          format: "der",
          type: "spki",
        });
        const ok = verify(null, Buffer.from(receipt.hash, "hex"), key, Buffer.from(receipt.signature, "base64"));
        if (!ok) errors.push(`receipt ${receipt.index}: bad signature`);
      } catch (error) {
        errors.push(`receipt ${receipt.index}: unusable key (${errorMessage(error)})`);
      }
      previous = receipt.hash;
    });
    return { ok: errors.length === 0, errors };
  }

  verify(): { ok: boolean; errors: string[] } {
    return ReceiptChain.verifyReceipts(this.#items, this.publicKeyBase64);
  }
}

export function checkGrant(policy: GrantPolicy, action: string, resource?: string): GrantDecision {
  if (!action || action.trim() === "") {
    return { allowed: false, reason: "empty action", escalation: null };
  }
  const grants = policy.grants ?? [];
  const exact = grants.includes(action);
  const wildcard = grants.some((grant) => grant === "*" || grant === `${action}:*`);
  const namespaceWildcard = grants.some((grant) => grant.endsWith(":*") && action.startsWith(grant.slice(0, -1)));
  const scoped = resource !== undefined && grants.includes(`${action}:${resource}`);
  if (exact || wildcard || namespaceWildcard || scoped) {
    return { allowed: true, reason: "grant matches", escalation: null };
  }
  const target = policy.escalation?.targetSid ?? null;
  if (target) {
    return {
      allowed: false,
      reason: `no grant for ${action}${resource ? `: ${resource}` : ""}`,
      escalation: { targetSid: target, reason: policy.escalation?.reason ?? "grant escalation required" },
    };
  }
  return { allowed: false, reason: `no grant for ${action}${resource ? `: ${resource}` : ""}`, escalation: null };
}

export function escalate(policy: GrantPolicy, action: string, resource?: string): GrantDecision {
  return checkGrant(policy, action, resource);
}

export async function answerWithCards(
  plugin: CardGroundingPlugin,
  query: string,
  memorySlug: string | null = null,
  memoryValue: string | null = null,
): Promise<{ text: string; refs: CardRef[]; memorySlug: string | null; memoryValue: string | null }> {
  const hits = await plugin.search(query, 5);
  const seen = new Set<string>();
  const refs: CardRef[] = [];
  for (const hit of hits) {
    const key = `${hit.cardId}:${hit.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    refs.push({
      cardId: hit.cardId,
      version: hit.version,
      recordHash: hit.recordHash,
      title: hit.title,
    });
  }
  const lines = refs.map((ref) => `- ${ref.title} (${ref.cardId} v${ref.version}, ${ref.recordHash.slice(0, 12)}…)`);
  if (memoryValue !== null && memorySlug !== null) {
    lines.push(`- Memory (${memorySlug}): ${memoryValue}`);
  }
  const text = lines.length ? `CARD-grounded answer:\n${lines.join("\n")}` : "No CARD grounding found.";
  return { text, refs, memorySlug, memoryValue };
}
