/** Live profile SID: committed compiler, Ed25519 receipts, minipae namespace.
 * The seckey and receipt private key stay in `workspace/.sid` and never enter
 * the stored profile. */
import { spawnSync } from "node:child_process";
import { createPrivateKey } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { AgentSidPublic } from "@openbot/contracts/ipc";
import { buildSidBundle, importSidBundle, memoryRoot } from "./bundle";
import { answerWithCards, checkGrant, compileSidProfile, ReceiptChain } from "./sid-layer";
import {
  type CardGroundingPlugin,
  canonicalJson,
  findForbiddenKeys,
  generateKeyPair,
  isHex64,
  type JsonValue,
  type KeyPair,
  type Receipt,
  type SidBundle,
  type SidMemoryEntry,
  type SidMemoryRef,
  type SidProfile,
  type SidProfileInput,
} from "./types";

const PYTHON = process.env.MINIPAE_PYTHON || "/opt/helixmain/venv/bin/python";
const BRIDGE = join(dirname(fileURLToPath(import.meta.url)), "minipae_bridge.py");
const CARD_TOOLS = ["card.get", "card.search", "card.page", "card.doors", "card.offers"] as const;

interface AdapterSummary {
  npub: string;
  namespace_slug: string;
  namespace_root: string | null;
  entries: SidMemoryEntry[];
  count: number;
  payload_sha256: string;
  exported_at: number;
}

export interface StoredSidDraft {
  workspacePath: string;
  name: string;
  description: string;
  grants?: string[];
}

function sidDirectory(workspacePath: string): string {
  return join(workspacePath, ".sid");
}

function privateKeyLike(value: unknown): boolean {
  if (Array.isArray(value)) return value.some((item) => privateKeyLike(item));
  if (value === null || typeof value !== "object") return false;
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  // biome-ignore lint/plugin: external profile data
  return Object.entries(value as Record<string, unknown>).some(
    ([key, item]) => /private|seckey|nsec/i.test(key) || privateKeyLike(item),
  );
}

// biome-ignore lint/plugin: external profile data
function callAdapter(request: Record<string, unknown>): AdapterSummary {
  const result = spawnSync(PYTHON, [BRIDGE], {
    input: JSON.stringify(request),
    encoding: "utf8",
    timeout: 30_000,
  });
  if (result.error) throw new Error(`minipae adapter could not start: ${result.error.message}`);
  if (result.status !== 0) {
    const detail = (result.stderr || result.stdout || "no output").trim().slice(0, 400);
    throw new Error(`minipae adapter failed: ${detail}`);
  }
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  return JSON.parse(result.stdout) as AdapterSummary;
}

function memoryRef(summary: AdapterSummary): SidMemoryRef {
  const ns = summary.namespace_slug.slice("mem/sid/".length);
  const entries = summary.entries.map((entry) => ({ key: entry.key, value: entry.value }));
  const root = memoryRoot(entries);
  if (summary.namespace_root !== root) {
    throw new Error("minipae namespace root does not match the SID memory root");
  }
  return {
    namespaceSlug: summary.namespace_slug,
    namespaceRoot: root,
    locator: `sidmem/v1:${ns}`,
    exportedAt: summary.exported_at,
    count: entries.length,
    entries,
    payloadSha256: summary.payload_sha256,
  };
}

function profileInput(
  id: string,
  version: number,
  draft: StoredSidDraft,
  memory: SidMemoryRef,
  grants: string[],
): SidProfileInput {
  return {
    id,
    version,
    name: draft.name,
    description: draft.description,
    model: null,
    tools: CARD_TOOLS.map((name) => ({ name, hash: null })),
    grants,
    budget: null,
    memory: {
      namespaceSlug: memory.namespaceSlug,
      namespaceRoot: memory.namespaceRoot,
      locator: memory.locator,
    },
    embodiment: null,
    escalation: null,
  };
}

function loadReceiptKey(workspacePath: string): { keys: KeyPair; publicKey: string } {
  const pem = readFileSync(join(sidDirectory(workspacePath), "receipt.pem"));
  const privateKey = createPrivateKey(pem);
  const publicKey = readFileSync(join(sidDirectory(workspacePath), "receipt.pub"), "utf8").trim();
  if (!publicKey) throw new Error("SID receipt public key is missing");
  return { keys: { privateKey, publicKeyDer: Buffer.from(publicKey, "base64") }, publicKey };
}

function writeReceiptKey(workspacePath: string, keys: KeyPair, publicKey: string): void {
  const directory = sidDirectory(workspacePath);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const pem = keys.privateKey.export({ format: "pem", type: "pkcs8" });
  writeFileSync(join(directory, "receipt.pem"), pem, { mode: 0o600 });
  chmodSync(join(directory, "receipt.pem"), 0o600);
  writeFileSync(join(directory, "receipt.pub"), `${publicKey}\n`, { mode: 0o600 });
}

function pack(
  npub: string,
  input: SidProfileInput,
  profile: SidProfile,
  memory: SidMemoryRef,
  publicKey: string,
  receipts: Receipt[],
): AgentSidPublic {
  const record: AgentSidPublic = {
    schema: "sid-profile/1",
    npub,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/plugin: external profile data
    sid: input as unknown as Record<string, unknown>,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/plugin: external profile data
    profile: profile as unknown as Record<string, unknown>,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/plugin: external profile data
    memory: memory as unknown as Record<string, unknown>,
    publicKey,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/plugin: external profile data
    receipts: receipts as unknown as Record<string, unknown>[],
  };
  const parsed = parseAgentSidPublic(record);
  if (!parsed) throw new Error("SID profile record failed its own check");
  return parsed;
}

export function createStoredSid(draft: StoredSidDraft): AgentSidPublic {
  const summary = callAdapter({ op: "init", directory: sidDirectory(draft.workspacePath), owner: "openbot" });
  const memory = memoryRef(summary);
  const keys = generateKeyPair();
  const publicKey = keys.publicKeyDer.toString("base64");
  writeReceiptKey(draft.workspacePath, keys, publicKey);
  const input = profileInput(`sid_${summary.namespace_slug.slice(-16)}`, 1, draft, memory, draft.grants ?? []);
  const profile = compileSidProfile(input);
  const chain = new ReceiptChain({ privateKey: keys.privateKey, publicKeyDer: keys.publicKeyDer });
  chain.append("sid.created", input.id, "ok", { npub: summary.npub });
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  return pack(summary.npub, input, profile, memory, publicKey, chain.items as Receipt[]);
}

export function renameStoredSid(current: AgentSidPublic, name: string, description: string): AgentSidPublic {
  const parsed = parseAgentSidPublic(current);
  if (!parsed) throw new Error("Stored SID is not valid");
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const input = parsed.sid as unknown as SidProfileInput;
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const memory = parsed.memory as unknown as SidMemoryRef;
  const nextInput = profileInput(
    input.id,
    input.version + 1,
    { workspacePath: "", name, description },
    memory,
    input.grants ?? [],
  );
  nextInput.memory = {
    namespaceSlug: memory.namespaceSlug,
    namespaceRoot: memory.namespaceRoot,
    locator: memory.locator,
  };
  const profile = compileSidProfile(nextInput);
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  return pack(parsed.npub, nextInput, profile, memory, parsed.publicKey, parsed.receipts as unknown as Receipt[]);
}

export function applyStoredSid(
  agent: { name: string; title: string; description: string; workspacePath: string; sid?: AgentSidPublic },
  draft: { name: string; title: string; description: string },
): void {
  agent.name = draft.name;
  agent.title = draft.title;
  agent.description = draft.description;
  agent.sid = agent.sid
    ? renameStoredSid(agent.sid, draft.name, draft.description)
    : createStoredSid({ workspacePath: agent.workspacePath, name: draft.name, description: draft.description });
}

export interface SidTaskInput {
  workspacePath: string;
  sid: AgentSidPublic;
  action: string;
  memoryKey?: string;
  memoryValue?: string;
  cardQuery?: string;
  cards?: CardGroundingPlugin;
}

export interface SidTaskResult {
  sid: AgentSidPublic;
  allowed: boolean;
  text: string | null;
}

export function runStoredSidTask(task: SidTaskInput): SidTaskResult {
  const current = parseAgentSidPublic(task.sid);
  if (!current) throw new Error("Stored SID is not valid");
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const input = current.sid as unknown as SidProfileInput;
  const decision = checkGrant({ grants: input.grants ?? [], escalation: input.escalation }, task.action);
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  let memory = current.memory as unknown as SidMemoryRef;
  let text: string | null = null;
  let result: "ok" | "denied" = decision.allowed ? "ok" : "denied";
  if (decision.allowed && task.memoryKey) {
    try {
      const summary = callAdapter({
        op: "put",
        directory: sidDirectory(task.workspacePath),
        owner: "openbot",
        key: task.memoryKey,
        value: task.memoryValue ?? "",
      });
      memory = memoryRef(summary);
      input.memory = {
        namespaceSlug: memory.namespaceSlug,
        namespaceRoot: memory.namespaceRoot,
        locator: memory.locator,
      };
    } catch (error) {
      result = "denied";
      text = error instanceof Error ? error.message : String(error);
    }
  }
  const { keys, publicKey } = loadReceiptKey(task.workspacePath);
  if (publicKey !== current.publicKey) throw new Error("SID receipt key does not match the stored identity");
  const chain = new ReceiptChain({
    privateKey: keys.privateKey,
    publicKeyDer: keys.publicKeyDer,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    receipts: current.receipts as unknown as Receipt[],
  });
  chain.append(task.action, task.memoryKey ?? task.cardQuery ?? null, result, {});
  const profile = compileSidProfile(input);
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const sid = pack(current.npub, input, profile, memory, current.publicKey, chain.items as Receipt[]);
  return { sid, allowed: result === "ok", text };
}

export async function runStoredSidCardTask(task: SidTaskInput): Promise<SidTaskResult> {
  const current = parseAgentSidPublic(task.sid);
  if (!current) throw new Error("Stored SID is not valid");
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const input = current.sid as unknown as SidProfileInput;
  const decision = checkGrant({ grants: input.grants ?? [], escalation: input.escalation }, task.action);
  let text: string | null = null;
  const result: "ok" | "denied" = decision.allowed ? "ok" : "denied";
  if (decision.allowed && task.cards && task.cardQuery) {
    const answer = await answerWithCards(task.cards, task.cardQuery, null, null);
    text = answer.text;
  }
  const { keys, publicKey } = loadReceiptKey(task.workspacePath);
  if (publicKey !== current.publicKey) throw new Error("SID receipt key does not match the stored identity");
  const chain = new ReceiptChain({
    privateKey: keys.privateKey,
    publicKeyDer: keys.publicKeyDer,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    receipts: current.receipts as unknown as Receipt[],
  });
  const meta: Record<string, JsonValue> = text ? { grounded: true } : {};
  chain.append(task.action, task.cardQuery ?? null, result, meta);
  const profile = compileSidProfile(input);
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const memory = current.memory as unknown as SidMemoryRef;
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const sid = pack(current.npub, input, profile, memory, current.publicKey, chain.items as Receipt[]);
  return { sid, allowed: result === "ok", text };
}

export function exportStoredSid(workspacePath: string, sid: AgentSidPublic): SidBundle {
  const current = parseAgentSidPublic(sid);
  if (!current) throw new Error("Stored SID is not valid");
  const { keys, publicKey } = loadReceiptKey(workspacePath);
  if (publicKey !== current.publicKey) throw new Error("SID receipt key does not match the stored identity");
  return buildSidBundle(
    {
      // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
      sid: current.sid as unknown as SidProfileInput,
      // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
      profile: current.profile as unknown as SidProfile,
      // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
      memory: current.memory as unknown as SidMemoryRef,
      // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
      receipts: current.receipts as unknown as Receipt[],
    },
    keys.privateKey,
    keys.publicKeyDer,
  );
}

export function importStoredSid(bundle: SidBundle, npub: string): AgentSidPublic {
  const opened = importSidBundle(bundle);
  const created = opened.receipts[0];
  if (!created || created.meta.npub !== npub) throw new Error("imported SID npub does not match the receipt");
  return pack(npub, opened.sid, opened.profile, opened.memory, bundle.publicKey, opened.receipts);
}

// biome-ignore lint/plugin: external profile data
export function restoreStoredMemory(workspacePath: string, envelope: Record<string, unknown>): AdapterSummary {
  return callAdapter({
    op: "restore",
    directory: sidDirectory(workspacePath),
    owner: "openbot",
    envelope,
  });
}

// biome-ignore lint/plugin: external profile data
export function foreignMemoryRejected(workspacePath: string, envelope: Record<string, unknown>): boolean {
  const result = spawnSync(PYTHON, [BRIDGE], {
    input: JSON.stringify({ op: "reject", directory: sidDirectory(workspacePath), owner: "openbot", envelope }),
    encoding: "utf8",
    timeout: 30_000,
  });
  if (result.status !== 0) throw new Error((result.stderr || "reject check failed").trim().slice(0, 400));
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const body = JSON.parse(result.stdout) as { rejected?: boolean };
  return body.rejected === true;
}

// biome-ignore lint/plugin: external profile data
export function readMemoryEnvelope(workspacePath: string): Record<string, unknown> {
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  // biome-ignore lint/plugin: external profile data
  return JSON.parse(readFileSync(join(sidDirectory(workspacePath), "memory.json"), "utf8")) as Record<string, unknown>;
}

export function parseAgentSidPublic(value: unknown): AgentSidPublic | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  // biome-ignore lint/plugin: external profile data
  const record = value as Record<string, unknown>;
  if (record.schema !== "sid-profile/1") return null;
  if (typeof record.npub !== "string" || !record.npub.startsWith("npub1")) return null;
  if (findForbiddenKeys(record).length > 0 || privateKeyLike(record)) return null;
  if (typeof record.publicKey !== "string" || record.publicKey.length < 16) return null;
  let profile: SidProfile;
  let input: SidProfileInput;
  try {
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    input = record.sid as SidProfileInput;
    profile = compileSidProfile(input);
  } catch {
    return null;
  }
  if (canonicalJson(profile) !== canonicalJson(record.profile)) return null;
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const memory = record.memory as SidMemoryRef;
  if (!memory || !Array.isArray(memory.entries)) return null;
  if (memory.namespaceSlug !== profile.memory?.namespaceSlug) return null;
  if (memory.namespaceRoot !== memoryRoot(memory.entries)) return null;
  if (memory.locator === null || !memory.locator.startsWith("sidmem/v1:")) return null;
  if (!isHex64(memory.payloadSha256)) return null;
  if (!Array.isArray(record.receipts) || record.receipts.length === 0) return null;
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const verified = ReceiptChain.verifyReceipts(record.receipts as Receipt[], record.publicKey);
  if (!verified.ok) return null;
  // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
  const first = record.receipts[0] as Receipt;
  if (first.meta.npub !== record.npub) return null;
  return {
    schema: "sid-profile/1",
    npub: record.npub,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/plugin: external profile data
    sid: input as unknown as Record<string, unknown>,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/plugin: external profile data
    profile: profile as unknown as Record<string, unknown>,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/plugin: external profile data
    memory: memory as unknown as Record<string, unknown>,
    publicKey: record.publicKey,
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/plugin: external profile data
    receipts: record.receipts as Record<string, unknown>[],
  };
}
