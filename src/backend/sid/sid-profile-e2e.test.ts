import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  applyStoredSid,
  createStoredSid,
  exportStoredSid,
  foreignMemoryRejected,
  importStoredSid,
  readMemoryEnvelope,
  restoreStoredMemory,
  runStoredSidCardTask,
  runStoredSidTask,
} from "./profile-record";
import { ReceiptChain } from "./sid-layer";
import type { CardGroundingPlugin } from "./types";

const roots: string[] = [];

function workspace(): string {
  const root = mkdtempSync(join(tmpdir(), "sid-profile-"));
  roots.push(root);
  return root;
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

const cards: CardGroundingPlugin = {
  async get() {
    return null;
  },
  async search() {
    return [
      {
        cardId: "card-nostlink",
        version: 4,
        recordHash: "a".repeat(64),
        title: "NostLink card",
        score: 1,
      },
    ];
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

describe("live SID profile", () => {
  it("creates a SID, records a task, and imports the same identity and memory", async () => {
    const home = workspace();
    const created = createStoredSid({
      workspacePath: home,
      name: "NostLink desk",
      description: "card grounded",
      grants: ["card.search", "memory:write"],
    });
    expect(created.npub.startsWith("npub1")).toBe(true);
    expect(JSON.stringify(created)).not.toContain("seckey");
    expect(readFileSync(join(home, ".sid", "receipt.pem"), "utf8")).toContain("PRIVATE KEY");
    expect(JSON.stringify(created)).not.toContain("PRIVATE KEY");

    const denied = runStoredSidTask({ workspacePath: home, sid: created, action: "publish" });
    expect(denied.allowed).toBe(false);

    const badKey = runStoredSidTask({
      workspacePath: home,
      sid: denied.sid,
      action: "memory:write",
      memoryKey: "office hours",
      memoryValue: "nope",
    });
    expect(badKey.allowed).toBe(false);
    expect(badKey.text ?? "").toMatch(/slug/);

    const remembered = runStoredSidTask({
      workspacePath: home,
      sid: badKey.sid,
      action: "memory:write",
      memoryKey: "office_hours",
      memoryValue: "weekdays 9 to 5",
    });
    expect(remembered.allowed).toBe(true);
    expect(remembered.sid.memory).toMatchObject({
      entries: [{ key: "office_hours", value: "weekdays 9 to 5" }],
    });

    const answered = await runStoredSidCardTask({
      workspacePath: home,
      sid: remembered.sid,
      action: "card.search",
      cardQuery: "pricing",
      cards,
    });
    expect(answered.allowed).toBe(true);
    expect(answered.text).toContain("CARD-grounded answer");
    expect(answered.text).toContain("NostLink card");

    const chain = ReceiptChain.verifyReceipts(
      // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
      answered.sid.receipts as unknown as Parameters<typeof ReceiptChain.verifyReceipts>[0],
      answered.sid.publicKey,
    );
    expect(chain.ok).toBe(true);
    expect(answered.sid.receipts).toHaveLength(5);

    const bundle = exportStoredSid(home, answered.sid);
    const imported = importStoredSid(bundle, answered.sid.npub);
    expect(imported.npub).toBe(answered.sid.npub);
    expect(imported.publicKey).toBe(answered.sid.publicKey);
    expect(imported.memory).toMatchObject(answered.sid.memory);

    const fresh = workspace();
    mkdirSync(join(fresh, ".sid"), { recursive: true, mode: 0o700 });
    copyFileSync(join(home, ".sid", "seckey"), join(fresh, ".sid", "seckey"));
    const restored = restoreStoredMemory(fresh, readMemoryEnvelope(home));
    expect(restored.npub).toBe(answered.sid.npub);
    expect(restored.namespace_slug).toBe(
      // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
      answered.sid.profile && (answered.sid.memory as { namespaceSlug: string }).namespaceSlug,
    );
    expect(restored.entries).toEqual([{ key: "office_hours", value: "weekdays 9 to 5" }]);
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    expect(restored.namespace_root).toBe((answered.sid.memory as { namespaceRoot: string }).namespaceRoot);

    const stranger = workspace();
    expect(foreignMemoryRejected(stranger, readMemoryEnvelope(home))).toBe(true);

    const agent = {
      name: "NostLink desk",
      title: "Desk",
      description: "card grounded",
      workspacePath: home,
      sid: answered.sid,
    };
    applyStoredSid(agent, { name: "NostLink desk renamed", title: "Desk", description: "still grounded" });
    expect(agent.name).toBe("NostLink desk renamed");
    expect(agent.title).toBe("Desk");
    expect(agent.sid?.npub).toBe(answered.sid.npub);
    // biome-ignore lint/nursery/noUnsafeTypeAssertion: external profile data
    // biome-ignore lint/correctness/noUnsafeOptionalChaining: external profile data
    expect((agent.sid?.profile as { name: string }).name).toBe("NostLink desk renamed");
  });
});
