# signature-verifier

Verify Ethereum `personal_sign` (EIP-191) signatures with **zero
dependencies**, Node.js >= 18:

- **Keccak-256 implemented from scratch** in
  [`src/keccak.js`](src/keccak.js) (~80 lines, Keccak-f[1600] over
  BigInt lanes). Node's built-in `sha3-256` is NIST SHA3 (domain byte
  `0x06`); Ethereum uses original Keccak (`0x01`) and the digests
  differ, so the built-in cannot be used.
- Signer recovery is delegated to the **ecrecover precompile
  (`0x01`)** through an `eth_call` to a public RPC — no secp256k1
  implementation to get subtly wrong.

## Usage

```console
$ node src/cli.js --message "hello world" \
    --signature 0xbb50e2d89a4ed70663d080659fe0ad4b9bc3e06c17a227433966cb59ceee020d6ed6ef9fc44300816ba0a57c739af43361c38471917d18f02c6939089b283f161c \
    --address 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf
hash:      0xd9eba16ed0ecae432b71fe008c98cc872bb4cc214d3220a36f365326cf807d68
v:         28
recovered: 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf
expected:  0x7e5f4552091a69125d5dfcb7b8c2659029395bdf
match:     true
```

Real output, 2026-12-23, recovered live via the precompile. The
signature is a known-answer test vector over `"hello world"` from the
throwaway test key `d = 1` (whose address above is public knowledge —
never send it funds). Exit code is 0 on match, 1 on mismatch/failure.

`--hash 0x<64 hex>` verifies a raw 32-byte digest instead of a
message; `--rpc <url>` overrides the default public endpoint.

As a library:

```js
import { parseSignature, eip191Hash, verifyMessage } from "./src/index.js";

parseSignature(sig);                       // { r, s, v, lowS }
eip191Hash("hello world");                 // "0xd9eba16e…"
await verifyMessage("hello world", sig, "0x7E5F…5Bdf"); // true
```

The parser normalises `v` 0/1 to 27/28, rejects EIP-155 transaction
`v` values (>= 35) and out-of-range `r`/`s`, and reports `lowS` —
high-s signatures are malleable, so the CLI warns instead of silently
accepting them.

## Test

```console
$ npm test        # node --test, 7 tests, mocked RPC — no network
```

Covers Keccak known vectors (empty, `"abc"`, the `Transfer` topic,
multi-block absorb), the EIP-191 hash and `r`/`s`/`v` split of the
vector above, ecrecover calldata layout, and the precompile call
shape. Live recovery is exercised by the CLI example, not the tests.

## Limitations

- Recovery needs an RPC endpoint (any chain works — ecrecover is a
  precompile everywhere); there is no offline secp256k1 recovery.
- EIP-191 `personal_sign` only. EIP-712 typed data and EIP-1271
  contract signatures are out of scope.
- Recovered addresses are lowercase (no EIP-55 checksum casing).

## License

MIT
