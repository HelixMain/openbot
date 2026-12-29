/**
 * Canonical JSON for the agent SID hash.
 * Same rules as sid/implementations/typescript/src/canonical.ts:
 * sorted keys, no space, ASCII escapes, empty arrays and objects dropped.
 */
import { createHash } from "node:crypto";

export function canonicalJson(value: unknown): string {
  return canonValue(prune(value));
}

export function canonicalHash(obj: Record<string, unknown>): string {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(obj)) {
    if (key !== "hash" && !key.startsWith("_")) body[key] = obj[key];
  }
  return createHash("sha256").update(canonicalJson(body), "utf8").digest("hex");
}

function canonValue(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (Array.isArray(value)) return `[${value.map(canonValue).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    return `{${keys.map((key) => `${canonStr(key)}:${canonValue(record[key])}`).join(",")}}`;
  }
  if (typeof value === "string") return canonStr(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non-finite number in certificate");
    return JSON.stringify(value);
  }
  return JSON.stringify(value);
}

function prune(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(prune);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>)) {
      const next = prune((value as Record<string, unknown>)[key]);
      if (Array.isArray(next) && next.length === 0) continue;
      if (next !== null && typeof next === "object" && !Array.isArray(next) && Object.keys(next).length === 0) {
        continue;
      }
      out[key] = next;
    }
    return out;
  }
  return value;
}

function canonStr(text: string): string {
  const inner = JSON.stringify(text).slice(1, -1);
  let out = "";
  for (const ch of inner) {
    const cp = ch.codePointAt(0) as number;
    if (cp < 128) out += ch;
    else if (cp < 65536) out += `\\u${cp.toString(16).padStart(4, "0")}`;
    else {
      const w = cp - 65536;
      const hi = 55296 + (w >> 10);
      const lo = 56320 + (w & 1023);
      out += `\\u${hi.toString(16).padStart(4, "0")}\\u${lo.toString(16).padStart(4, "0")}`;
    }
  }
  return `"${out}"`;
}
