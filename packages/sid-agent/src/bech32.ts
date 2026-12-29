/** BIP-173 bech32. Used only to spell an npub from a 32-byte public key. */
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (const value of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i] as number;
  }
  return chk;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (const ch of hrp) out.push(ch.charCodeAt(0) >> 5);
  out.push(0);
  for (const ch of hrp) out.push(ch.charCodeAt(0) & 31);
  return out;
}

function checksum(hrp: string, data: number[]): number[] {
  const mod = polymod(hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0])) ^ 1;
  const out: number[] = [];
  for (let pos = 0; pos < 6; pos++) out.push((mod >> (5 * (5 - pos))) & 31);
  return out;
}

export function encodeBech32(hrp: string, data: number[]): string {
  const combined = data.concat(checksum(hrp, data));
  let text = `${hrp}1`;
  for (const value of combined) text += CHARSET[value];
  return text;
}

export function decodeBech32(text: string): { hrp: string; data: number[] } {
  const lower = text.toLowerCase();
  const split = lower.lastIndexOf("1");
  if (split < 1 || split + 7 > lower.length) throw new Error("bad bech32");
  const hrp = lower.slice(0, split);
  const values: number[] = [];
  for (const ch of lower.slice(split + 1)) {
    const idx = CHARSET.indexOf(ch);
    if (idx < 0) throw new Error("bad bech32 char");
    values.push(idx);
  }
  if (polymod(hrpExpand(hrp).concat(values)) !== 1) throw new Error("bad bech32 checksum");
  return { hrp, data: values.slice(0, -6) };
}

export function convertBits(data: Uint8Array, from: number, to: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << to) - 1;
  const out: number[] = [];
  for (const value of data) {
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad && bits) out.push((acc << (to - bits)) & maxv);
  return out;
}

export function npubFromX(x: Uint8Array): string {
  if (x.length !== 32) throw new Error("npub needs 32 bytes");
  return encodeBech32("npub", convertBits(x, 8, 5, true));
}
