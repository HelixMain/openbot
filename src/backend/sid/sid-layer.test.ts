import { describe, expect, it } from "vitest";
import { buildSidBundle, importSidBundle, memoryRoot, SidBundleError, verifySidBundle } from "./bundle";
import { answerWithCards, checkGrant, compileSidProfile, ReceiptChain } from "./sid-layer";
import {
  type CardGroundingPlugin,
  generateKeyPair,
  type SidMemoryEntry,
  type SidMemoryRef,
  type SidProfileInput,
} from "./types";

const NS_ROOT = "mem/sid/0123456789abcdef";
const NS_ROOT_HASH = "e".repeat(64);
const HASH = "a".repeat(64);

const MEM_ENTRIES: SidMemoryEntry[] = [
  { key: "profile/name", value: "Oracle" },
  { key: "notes/1", value: "first" },
];
const MEM_ROOT = memoryRoot(MEM_ENTRIES);
if (MEM_ROOT === null) throw new Error("non-empty memory entries must have a root");
const FIRST_ENTRY = MEM_ENTRIES[0];
if (FIRST_ENTRY === undefined) throw new Error("MEM_ENTRIES must not be empty");

function makeMemory(entries: SidMemoryEntry[]): SidMemoryRef {
  return {
    namespaceSlug: NS_ROOT,
    namespaceRoot: memoryRoot(entries),
    locator: "sidmem/v1:test",
    exportedAt: 1_700_000_000,
    count: entries.length,
    entries,
    payloadSha256: "b".repeat(64),
  };
}

function baseSid(): SidProfileInput {
  return {
    id: "sid_test-agent",
    version: 1,
    name: "Test SID",
    description: "card-grounded test agent",
    model: { provider: "openai", id: "gpt-test", revision: null },
    tools: [
      { name: "memory_read", hash: null },
      { name: "card_search", hash: HASH },
    ],
    grants: ["tool:*", "memory:read"],
    budget: { amount: 5, currency: "USD", period: "run" },
    memory: {
      namespaceSlug: NS_ROOT,
      namespaceRoot: NS_ROOT_HASH,
      locator: "sidmem/v1:test",
    },
    embodiment: null,
    escalation: { targetSid: "sid_other-agent", reason: "need card rights" },
  };
}

describe("SID profile compiler", () => {
  it("compiles a SID document into a pinned OpenBot profile with safe defaults", () => {
    const profile = compileSidProfile(baseSid());
    expect(profile.id).toBe("sid_test-agent");
    expect(profile.model).toEqual({ provider: "openai", id: "gpt-test", revision: null });
    expect(profile.tools.map((tool) => tool.name)).toEqual(["memory_read", "card_search"]);
    expect(profile.grants).toEqual(["tool:*", "memory:read"]);
    expect(profile.budget).toEqual({ amount: 5, currency: "USD", period: "run" });
    expect(profile.memory?.namespaceSlug).toBe(NS_ROOT);
    expect(profile.memory?.namespaceRoot).toBe(NS_ROOT_HASH);
    expect(profile.embodiment).toEqual({
      provider: "gnm",
      headParamsHash: null,
      bodyParamsHash: null,
      expressionMap: null,
      consentRef: null,
    });
    expect(profile.escalation?.targetSid).toBe("sid_other-agent");
    expect(profile.sourceHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("uses safe defaults when optional sections are absent", () => {
    const profile = compileSidProfile({
      id: "sid_min",
      version: 1,
      name: "Minimal",
      model: null,
      tools: null,
      grants: null,
      budget: null,
      memory: null,
      embodiment: null,
      escalation: null,
    });
    expect(profile.tools).toEqual([]);
    expect(profile.grants).toEqual([]);
    expect(profile.budget).toBeNull();
    expect(profile.memory).toBeNull();
    expect(profile.embodiment.provider).toBe("gnm");
  });

  it("rejects forbidden secret fields and bad embodiment consent", () => {
    const withSecret = { ...baseSid(), private_key: "not-a-real-secret" };
    expect(() => compileSidProfile(withSecret)).toThrow(/forbidden secret field/);
    const gated = {
      ...baseSid(),
      embodiment: {
        provider: "gnm" as const,
        headParamsHash: HASH,
        bodyParamsHash: null,
        expressionMap: null,
        consentRef: null,
      },
    };
    expect(() => compileSidProfile(gated)).toThrow(/consentRef is required/);
    const consented = compileSidProfile({
      ...gated,
      embodiment: { ...gated.embodiment, consentRef: "consent-1" },
    });
    expect(consented.embodiment.headParamsHash).toBe(HASH);
  });

  it("rejects duplicate tools, bad budgets and a bad memory root", () => {
    expect(() =>
      compileSidProfile({
        ...baseSid(),
        tools: [
          { name: "same", hash: null },
          { name: "same", hash: null },
        ],
      }),
    ).toThrow(/duplicate tool/);
    expect(() =>
      compileSidProfile({
        ...baseSid(),
        budget: { amount: 0, currency: "USD", period: null },
      }),
    ).toThrow(/positive finite number/);
    expect(() =>
      compileSidProfile({
        ...baseSid(),
        memory: { namespaceSlug: NS_ROOT, namespaceRoot: "not-a-hash", locator: "x" },
      }),
    ).toThrow(/64-hex/);
  });

  it("accepts a namespace with a null root while empty", () => {
    const profile = compileSidProfile({
      ...baseSid(),
      memory: { namespaceSlug: NS_ROOT, namespaceRoot: null, locator: "sidmem/v1:test" },
    });
    expect(profile.memory?.namespaceSlug).toBe(NS_ROOT);
    expect(profile.memory?.namespaceRoot).toBeNull();
    expect(profile.memory?.locator).toBe("sidmem/v1:test");
  });
});

describe("receipt chain", () => {
  it("appends signed receipts and verifies the hash-chained chain", () => {
    const keys = generateKeyPair();
    const chain = new ReceiptChain({ privateKey: keys.privateKey, publicKeyDer: keys.publicKeyDer });
    chain.append("create", "sid_test-agent", "ok", { version: 1 });
    chain.append("run", "sid_test-agent", "ok", { task: "card-grounded answer" });
    chain.append("export", "sid_test-agent", "ok", { count: 2 });
    const result = chain.verify();
    expect(result.ok).toBe(true);
    expect(result.errors).toEqual([]);
    expect(chain.items).toHaveLength(3);
    expect(chain.items[0]?.prev).toBe("none");
    expect(chain.items[1]?.prev).toBe(chain.items[0]?.hash);
  });

  it("detects a tampered receipt", () => {
    const keys = generateKeyPair();
    const chain = new ReceiptChain({ privateKey: keys.privateKey, publicKeyDer: keys.publicKeyDer });
    chain.append("create", "sid_test-agent");
    chain.append("run", "sid_test-agent");
    const tampered = chain.items.map((receipt, index) => (index === 1 ? { ...receipt, action: "tampered" } : receipt));
    expect(ReceiptChain.verifyReceipts(tampered, chain.publicKeyBase64).ok).toBe(false);
  });
});

describe("grants and escalation", () => {
  const policy = {
    grants: ["tool:*", "memory:read"],
    escalation: { targetSid: "sid_other-agent", reason: "need card rights" },
  };

  it("allows exact, scoped and namespace wildcard grants", () => {
    expect(checkGrant(policy, "tool:card_search", "profile/name").allowed).toBe(true);
    expect(checkGrant(policy, "memory:read").allowed).toBe(true);
    expect(checkGrant(policy, "tool:anything").allowed).toBe(true);
  });

  it("denies without an escalation target and escalates with one", () => {
    const denied = checkGrant(policy, "memory:write");
    expect(denied.allowed).toBe(false);
    expect(denied.escalation?.targetSid).toBe("sid_other-agent");
    const noTarget = checkGrant({ grants: ["memory:read"], escalation: null }, "memory:write");
    expect(noTarget.allowed).toBe(false);
    expect(noTarget.escalation).toBeNull();
  });
});

describe("CARD grounding plug-in", () => {
  const ref = { cardId: "card_42", version: 3, recordHash: HASH, title: "Carrier card" };
  const plugin: CardGroundingPlugin = {
    async get(cardId: string, version?: number) {
      return cardId === "card_42" && (version ?? 3) === 3 ? ref : null;
    },
    async search() {
      return [{ ...ref, score: 0.9, snippet: "grounded snippet" }];
    },
    async page() {
      return { items: [ref], nextCursor: null };
    },
    async doors() {
      return ["door_a", "door_b"];
    },
    async offers() {
      return ["offer_1"];
    },
  };

  it("grounds an answer with card refs and the scoped memory slice", async () => {
    expect(await plugin.get("card_42")).toEqual(ref);
    expect(await plugin.get("card_42", 2)).toBeNull();
    expect(await plugin.page("card_42")).toEqual({ items: [ref], nextCursor: null });
    expect(await plugin.doors("card_42")).toEqual(["door_a", "door_b"]);
    expect(await plugin.offers("card_42")).toEqual(["offer_1"]);
    const answer = await answerWithCards(plugin, "carrier terms", "mem/sid/0123456789abcdef/profile/name", "Oracle");
    expect(answer.refs).toHaveLength(1);
    expect(answer.refs[0]?.cardId).toBe("card_42");
    expect(answer.text).toContain("CARD-grounded answer");
    expect(answer.text).toContain("Carrier card");
    expect(answer.text).toContain("Memory (mem/sid/0123456789abcdef/profile/name): Oracle");
  });
});

describe("portable SID bundle", () => {
  it("E2E: create SID, run task, receipt chain, export, import into a fresh profile, same memory slice, CARD-grounded answer", async () => {
    const keys = generateKeyPair();
    const sid = baseSid();
    const profile = compileSidProfile(sid);
    const chain = new ReceiptChain({ privateKey: keys.privateKey, publicKeyDer: keys.publicKeyDer });
    chain.append("create", sid.id, "ok", { version: 1 });
    chain.append("run", sid.id, "ok", { task: "card-grounded answer" });
    chain.append("export", sid.id, "ok", { count: 2 });
    const memory = makeMemory(MEM_ENTRIES);
    const bundle = buildSidBundle(
      { sid, profile, memory, receipts: [...chain.items] },
      keys.privateKey,
      keys.publicKeyDer,
    );
    const verified = verifySidBundle(bundle);
    expect(verified.ok).toBe(true);
    expect(verified.errors).toEqual([]);
    expect(chain.verify().ok).toBe(true);
    const imported = importSidBundle(bundle);
    expect(imported.profile.id).toBe(profile.id);
    expect(imported.memory.namespaceSlug).toBe(NS_ROOT);
    expect(imported.memory.namespaceRoot).toBe(MEM_ROOT);
    expect(imported.receipts).toHaveLength(3);
    const fresh = compileSidProfile(sid);
    expect(fresh.sourceHash).toBe(profile.sourceHash);
    expect(imported.profile.sourceHash).toBe(fresh.sourceHash);
    expect(verifySidBundle(bundle, keys.publicKeyDer.toString("base64")).ok).toBe(true);
    const plugin: CardGroundingPlugin = {
      async get() {
        return null;
      },
      async search() {
        return [{ cardId: "card_42", version: 3, recordHash: HASH, title: "Carrier card", score: 0.9 }];
      },
      async page() {
        return { items: [], nextCursor: null };
      },
      async doors() {
        return [];
      },
      async offers() {
        return [];
      },
    };
    const answer = await answerWithCards(plugin, "carrier terms", `${NS_ROOT}/profile/name`, "Oracle");
    expect(answer.refs).toHaveLength(1);
    expect(answer.text).toContain("CARD-grounded answer");
    expect(answer.text).toContain("Carrier card");
    expect(answer.memorySlug).toBe(`${NS_ROOT}/profile/name`);
  });

  it("rejects a tampered profile, wrong key and broken receipt chain", () => {
    const keys = generateKeyPair();
    const sid = baseSid();
    const profile = compileSidProfile(sid);
    const chain = new ReceiptChain({ privateKey: keys.privateKey, publicKeyDer: keys.publicKeyDer });
    chain.append("create", sid.id);
    const memory = makeMemory([FIRST_ENTRY]);
    const bundle = buildSidBundle(
      { sid, profile, memory, receipts: [...chain.items] },
      keys.privateKey,
      keys.publicKeyDer,
    );

    const tamperedProfile = { ...bundle, profile: { ...bundle.profile, name: "Changed" } };
    expect(verifySidBundle(tamperedProfile).ok).toBe(false);

    const other = generateKeyPair();
    const wrongKey = buildSidBundle(
      { sid, profile, memory, receipts: [...chain.items] },
      other.privateKey,
      other.publicKeyDer,
    );
    expect(verifySidBundle(wrongKey, keys.publicKeyDer.toString("base64")).ok).toBe(false);

    const first = bundle.receipts[0];
    if (!first) throw new Error("missing first receipt");
    const brokenReceipts = { ...bundle, receipts: [{ ...first, action: "tampered" }] };
    expect(verifySidBundle(brokenReceipts).ok).toBe(false);
  });

  it("refuses an import with a bad signature", () => {
    const keys = generateKeyPair();
    const sid = baseSid();
    const profile = compileSidProfile(sid);
    const chain = new ReceiptChain({ privateKey: keys.privateKey, publicKeyDer: keys.publicKeyDer });
    chain.append("create", sid.id);
    const memory = makeMemory([]);
    const bundle = buildSidBundle(
      { sid, profile, memory, receipts: [...chain.items] },
      keys.privateKey,
      keys.publicKeyDer,
    );
    const forged = { ...bundle, signature: "AAAA" };
    expect(() => importSidBundle(forged)).toThrow(SidBundleError);
  });

  it("accepts an empty memory with a null root and rejects a wrong root", () => {
    const keys = generateKeyPair();
    const sid = baseSid();
    const profile = compileSidProfile(sid);
    const chain = new ReceiptChain({ privateKey: keys.privateKey, publicKeyDer: keys.publicKeyDer });
    chain.append("create", sid.id);
    const empty = makeMemory([]);
    const bundle = buildSidBundle(
      { sid, profile, memory: empty, receipts: [...chain.items] },
      keys.privateKey,
      keys.publicKeyDer,
    );
    expect(verifySidBundle(bundle).ok).toBe(true);
    expect(importSidBundle(bundle).memory.namespaceRoot).toBeNull();
    expect(() =>
      buildSidBundle(
        { sid, profile, memory: { ...empty, namespaceRoot: "0".repeat(64) }, receipts: [...chain.items] },
        keys.privateKey,
        keys.publicKeyDer,
      ),
    ).toThrow(SidBundleError);
  });
});
