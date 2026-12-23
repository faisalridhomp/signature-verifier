import { test } from "node:test";
import assert from "node:assert/strict";
import {
  keccak256Hex,
  parseSignature,
  eip191Hash,
  buildEcrecoverCalldata,
  decodeRecoveredAddress,
  recoverAddress,
} from "../src/index.js";

// Known-answer vector: EIP-191 signature over "hello world" made with
// the throwaway test key d=1 (address below is the well-known d=1
// address). Recovery against a live RPC is exercised manually via the
// CLI (see README); unit tests mock the RPC so they run offline.
const VECTOR = {
  message: "hello world",
  hash: "0xd9eba16ed0ecae432b71fe008c98cc872bb4cc214d3220a36f365326cf807d68",
  signature:
    "0xbb50e2d89a4ed70663d080659fe0ad4b9bc3e06c17a227433966cb59ceee020d" +
    "6ed6ef9fc44300816ba0a57c739af43361c38471917d18f02c6939089b283f16" +
    "1c",
  r: "0xbb50e2d89a4ed70663d080659fe0ad4b9bc3e06c17a227433966cb59ceee020d",
  s: "0x6ed6ef9fc44300816ba0a57c739af43361c38471917d18f02c6939089b283f16",
  v: 28,
  address: "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
};

test("keccak-256 known vectors (not SHA3)", () => {
  assert.equal(
    keccak256Hex(Buffer.alloc(0)),
    "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
  );
  assert.equal(
    keccak256Hex(Buffer.from("abc")),
    "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
  );
  assert.equal(
    keccak256Hex(Buffer.from("Transfer(address,address,uint256)")),
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
  );
  // Multi-block absorb (past the 136-byte rate):
  assert.equal(
    keccak256Hex(Buffer.alloc(200, 0x61)),
    "0x96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d",
  );
});

test("EIP-191 hash of the vector message", () => {
  assert.equal(eip191Hash(VECTOR.message), VECTOR.hash);
});

test("parses the vector signature into r/s/v", () => {
  const parsed = parseSignature(VECTOR.signature);
  assert.equal(parsed.r, VECTOR.r);
  assert.equal(parsed.s, VECTOR.s);
  assert.equal(parsed.v, VECTOR.v);
  assert.equal(parsed.lowS, true);
});

test("v 0/1 normalises to 27/28; junk is rejected", () => {
  const withV = (v) => VECTOR.signature.slice(0, -2) + v;
  assert.equal(parseSignature(withV("00")).v, 27);
  assert.equal(parseSignature(withV("01")).v, 28);
  assert.throws(() => parseSignature(withV("25")), RangeError); // EIP-155 v=37
  assert.throws(() => parseSignature("0x1234"), TypeError);
  assert.throws(() => parseSignature(VECTOR.signature.slice(2)), TypeError);
  const zeroR = "0x" + "00".repeat(32) + VECTOR.s.slice(2) + "1c";
  assert.throws(() => parseSignature(zeroR), /r out of range/);
});

test("ecrecover calldata layout: hash || v || r || s", () => {
  const data = buildEcrecoverCalldata(VECTOR.hash, VECTOR.signature);
  assert.equal(data.length, 2 + 64 * 4);
  assert.equal(data.slice(0, 66), VECTOR.hash);
  assert.equal(BigInt("0x" + data.slice(66, 130)), 28n);
  assert.equal("0x" + data.slice(130, 194), VECTOR.r);
  assert.equal("0x" + data.slice(194), VECTOR.s);
});

test("decodeRecoveredAddress handles empty/zero output", () => {
  assert.equal(decodeRecoveredAddress("0x"), null);
  assert.equal(decodeRecoveredAddress("0x" + "00".repeat(32)), null);
  assert.equal(
    decodeRecoveredAddress("0x" + "00".repeat(12) + VECTOR.address.slice(2)),
    VECTOR.address,
  );
});

// Mocked RPC: asserts the eth_call goes to the 0x01 precompile.
test("recoverAddress calls the ecrecover precompile (mocked RPC)", async () => {
  let seen;
  const fetchImpl = async (url, init) => {
    seen = JSON.parse(init.body);
    return {
      ok: true,
      json: async () => ({
        jsonrpc: "2.0",
        id: 1,
        result: "0x" + "00".repeat(12) + VECTOR.address.slice(2),
      }),
    };
  };
  const recovered = await recoverAddress(VECTOR.hash, VECTOR.signature, { fetchImpl });
  assert.equal(recovered, VECTOR.address);
  assert.equal(seen.method, "eth_call");
  assert.equal(seen.params[0].to, "0x0000000000000000000000000000000000000001");
});
