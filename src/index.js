// Verify Ethereum personal_sign (EIP-191) signatures with zero
// dependencies: Keccak-256 is implemented in ./keccak.js, and signer
// recovery is delegated to the ecrecover precompile (0x01) through an
// eth_call to a public RPC — no secp256k1 code to get wrong here.

import { keccak256 } from "./keccak.js";

export { keccak256, keccak256Hex } from "./keccak.js";

export const ECRECOVER_PRECOMPILE = "0x0000000000000000000000000000000000000001";
// secp256k1 group order.
export const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/**
 * Parse a 65-byte signature (r || s || v) into its parts.
 * v of 0/1 is normalised to 27/28; EIP-155 transaction v values
 * (>= 35) are rejected — they don't belong in personal_sign.
 */
export function parseSignature(signature) {
  if (typeof signature !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
    throw new TypeError("signature must be 0x + 130 hex chars (65 bytes: r, s, v)");
  }
  const body = signature.slice(2).toLowerCase();
  const r = BigInt("0x" + body.slice(0, 64));
  const s = BigInt("0x" + body.slice(64, 128));
  let v = parseInt(body.slice(128), 16);
  if (v === 0 || v === 1) v += 27;
  if (v !== 27 && v !== 28) {
    throw new RangeError(`invalid v=${v} for personal_sign (want 27/28, or 0/1)`);
  }
  if (r === 0n || r >= SECP256K1_N) throw new RangeError("r out of range [1, n)");
  if (s === 0n || s >= SECP256K1_N) throw new RangeError("s out of range [1, n)");
  return {
    r: "0x" + body.slice(0, 64),
    s: "0x" + body.slice(64, 128),
    v,
    // High-s signatures are malleable (the flipped twin also verifies);
    // ecrecover accepts them, so this is reported, not rejected.
    lowS: s <= SECP256K1_N / 2n,
  };
}

/** EIP-191 hash: keccak256("\x19Ethereum Signed Message:\n" + len + message). */
export function eip191Hash(message) {
  const bytes = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
  const prefix = Buffer.from(`\x19Ethereum Signed Message:\n${bytes.length}`, "utf8");
  return "0x" + keccak256(Buffer.concat([prefix, bytes])).toString("hex");
}

/** Calldata for the ecrecover precompile: hash || v || r || s, 32 bytes each. */
export function buildEcrecoverCalldata(hash, signature) {
  if (typeof hash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(hash)) {
    throw new TypeError("hash must be 0x + 64 hex chars (32 bytes)");
  }
  const { r, s, v } = parseSignature(signature);
  return (
    hash.toLowerCase() +
    v.toString(16).padStart(64, "0") +
    r.slice(2) +
    s.slice(2)
  );
}

/** Decode ecrecover output: 12 padding bytes + 20-byte address (or empty). */
export function decodeRecoveredAddress(hex) {
  if (!hex || hex === "0x") return null; // precompile returns empty on bad input
  if (typeof hex !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(hex)) {
    throw new TypeError(`unexpected ecrecover output: ${JSON.stringify(hex)}`);
  }
  const address = "0x" + hex.slice(26).toLowerCase();
  return address === "0x0000000000000000000000000000000000000000" ? null : address;
}

/**
 * Recover the signer address for a 32-byte hash + signature, via
 * eth_call to the ecrecover precompile on a public RPC.
 * Returns a lowercase address, or null if recovery fails.
 */
export async function recoverAddress(hash, signature, { rpc = "https://ethereum-rpc.publicnode.com", fetchImpl = fetch, timeoutMs = 10000 } = {}) {
  const response = await fetchImpl(rpc, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_call",
      params: [{ to: ECRECOVER_PRECOMPILE, data: buildEcrecoverCalldata(hash, signature) }, "latest"],
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`RPC returned HTTP ${response.status}`);
  const body = await response.json();
  if (body.error) throw new Error(`RPC error ${body.error.code}: ${body.error.message}`);
  return decodeRecoveredAddress(body.result);
}

/** Recover the signer of an EIP-191 personal_sign message. */
export async function recoverMessageSigner(message, signature, options = {}) {
  return recoverAddress(eip191Hash(message), signature, options);
}

/** True if `signature` over `message` was made by `expectedAddress`. */
export async function verifyMessage(message, signature, expectedAddress, options = {}) {
  const recovered = await recoverMessageSigner(message, signature, options);
  return recovered !== null && recovered === expectedAddress.toLowerCase();
}
