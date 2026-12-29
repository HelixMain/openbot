import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { createAgentSid, exportBundle, importBundle, runTask, verifyChain } from "./agentSid.ts";
import { decodeBech32, npubFromX } from "./bech32.ts";
import { canonicalHash } from "./canonical.ts";

const bornAt = "2026-12-28T22:00:00Z";

function sample(grants: Record<string, "allow" | "ask" | "deny"> = { "card.search": "allow" }) {
  return createAgentSid({
    profile: {
      name: "Desk agent",
      title: "Front desk",
      description: "Answers only from the business card.",
    },
    model: { provider: "local", id: "fixture-model", revision: "1" },
    skills: ["card-grounding"],
    tools: [{ name: "card.search", hash: null }],
    grants,
    budgetCap: 2,
    bornAt,
    card: {
      cardId: "card_desk",
      cardVersion: 1,
      pages: [{ id: "hours", text: "The office hours are 9 to 5.", doors: ["front"], offers: ["visit"] }],
    },
  });
}

test("npub round-trips a 32-byte key", () => {
  const raw = new Uint8Array(32);
  raw[0] = 2;
  raw[31] = 9;
  const npub = npubFromX(raw);
  assert.equal(npub.startsWith("npub1"), true);
  assert.equal(npub.length, 63);
  assert.equal(decodeBech32(npub).hrp, "npub");
});

test("canonical hash matches the SID Python canonicalizer", () => {
  const body = { b: 1, a: "ok", nested: { z: [], y: "mem/sid/ab" } };
  const js = canonicalHash(body);
  const py = spawnSync(
    "python3",
    [
      "-c",
      "import json,sys; sys.path.insert(0,'/opt/helixmain/repos/sid/implementations/python'); from canonical import canonical_hash; print(canonical_hash(json.loads(sys.stdin.read())))",
    ],
    { input: JSON.stringify(body), encoding: "utf8" },
  );
  assert.equal(py.status, 0, py.stderr);
  assert.equal(js, py.stdout.trim());
});

test("create, card task, export, import on a fresh record", () => {
  const born = sample();
  assert.equal(born.document.format, "openbot-agent-sid/0.1");
  assert.match(born.document.npub as string, /^npub1/);
  assert.equal((born.document.embodiment as { consent_ref: null }).consent_ref, null);
  assert.equal((born.document.embodiment as { head_params_hash: null }).head_params_hash, null);
  assert.equal((born.document.memory as { slug: string }).slug.startsWith("mem/sid/"), true);
  assert.equal(JSON.stringify(born.document).includes("pkcs8"), false);
  assert.deepEqual(verifyChain(born.receipts, born.publicKeyPem, born.document.hash as string), []);

  const task = runTask(born, { tool: "card.search", query: "office hours", at: "2026-12-28T22:01:00Z" });
  assert.equal(task.decision, "allow");
  assert.equal(task.grounded, true);
  assert.equal(task.text, "The office hours are 9 to 5.");
  assert.deepEqual(verifyChain(born.receipts, born.publicKeyPem, born.document.hash as string), []);

  const missing = runTask(born, { tool: "card.search", query: "secret price", at: "2026-12-28T22:02:00Z" });
  assert.equal(missing.grounded, false);
  assert.equal(missing.text, null);

  const bundle = exportBundle(born, true);
  const fresh = importBundle(bundle);
  assert.equal(fresh.document.npub, born.document.npub);
  assert.equal(fresh.document.hash, born.document.hash);
  assert.equal(
    (fresh.document.memory as { namespace_root: string }).namespace_root,
    (born.document.memory as { namespace_root: string }).namespace_root,
  );
  assert.equal(
    (fresh.document.memory as { entries: { value: string }[] }).entries[0].value,
    "The office hours are 9 to 5.",
  );
  assert.notEqual(fresh.privateKeyPem, "");
});

test("a changed receipt fails import", () => {
  const born = sample();
  const bundle = exportBundle(born, false);
  bundle.receipts[0]!.detail = "tampered";
  assert.throws(() => importBundle(bundle), /hash|signature|bundle/);
});

test("embodiment wrapper rejects loose values", () => {
  const loose = [
    [{ extra: true }, /unknown keys/],
    [{ expression_map: {} }, /non-empty object/],
    [{ head_params_hash: { raw: 1 } }, /raw param payload/],
    [{ consent_ref: "" }, /non-empty string or null/],
  ] as const;
  for (const [embodiment, pattern] of loose) {
    assert.throws(() => createAgentSid({ ...sampleInput(), embodiment: embodiment as never }), pattern);
  }
});

test("embodiment values stay closed without consent", () => {
  assert.throws(
    () =>
      sample({ "card.search": "allow" }) &&
      createAgentSid({
        ...sampleInput(),
        embodiment: { head_params_hash: "a".repeat(64) },
      }),
    /consent_ref/,
  );
});

test("ask climbs the ladder and then refuses", () => {
  const born = sample({ "card.search": "ask" });
  const first = runTask(born, { tool: "card.search", query: "office hours", at: "2026-12-28T22:03:00Z" });
  assert.equal(first.decision, "escalate");
  assert.equal(first.rung, "section-lead");
  assert.equal(first.text, null);
  const second = runTask(born, { tool: "card.search", query: "office hours", at: "2026-12-28T22:04:00Z" });
  assert.equal(second.rung, "owner");
  const third = runTask(born, { tool: "card.search", query: "office hours", at: "2026-12-28T22:05:00Z" });
  assert.equal(third.decision, "deny");
  assert.equal(third.rung, "refuse");
  assert.equal((born.document.memory as { entries: unknown[] }).entries.length, 0);
});

test("a private key field is rejected", () => {
  const input = sampleInput();
  (input as { nsec?: string }).nsec = "nope";
  assert.throws(() => createAgentSid(input), /forbidden key/);
});

function sampleInput() {
  return {
    profile: { name: "Desk agent", title: "Front desk", description: "Answers only from the business card." },
    model: { provider: "local", id: "fixture-model", revision: "1" as string | null },
    skills: ["card-grounding"],
    tools: [{ name: "card.search", hash: null }],
    grants: { "card.search": "allow" as const },
    budgetCap: 2,
    bornAt,
    card: {
      cardId: "card_desk",
      cardVersion: 1,
      pages: [{ id: "hours", text: "The office hours are 9 to 5.", doors: ["front"], offers: ["visit"] }],
    },
  };
}
