#!/usr/bin/env node
// Usage:
//   node src/cli.js --message "hello world" --signature 0x… [--address 0x…] [--rpc <url>]
//   node src/cli.js --hash 0x<64 hex>       --signature 0x… [--address 0x…]
import { eip191Hash, parseSignature, recoverAddress } from "./index.js";

const args = process.argv.slice(2);
const flag = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);

if (args.length === 0 || args.includes("--help")) {
  console.error('usage: signature-verifier --message "<text>" --signature 0x… [--address 0x…] [--rpc <url>]');
  console.error("       signature-verifier --hash 0x<64 hex> --signature 0x… [--address 0x…]");
  process.exit(args.includes("--help") ? 0 : 1);
}

try {
  const signature = flag("--signature");
  if (!signature) throw new Error("--signature is required");
  const parsed = parseSignature(signature);
  const hash = flag("--hash") ?? (flag("--message") !== undefined ? eip191Hash(flag("--message")) : null);
  if (!hash) throw new Error("give --message or --hash");

  console.log(`hash:      ${hash}`);
  console.log(`v:         ${parsed.v}${parsed.lowS ? "" : " (warning: high-s, malleable)"}`);
  const recovered = await recoverAddress(hash, signature, {
    rpc: flag("--rpc") ?? "https://ethereum-rpc.publicnode.com",
  });
  console.log(`recovered: ${recovered ?? "(recovery failed — invalid signature for this hash)"}`);
  const expected = flag("--address");
  if (expected) {
    const match = recovered !== null && recovered === expected.toLowerCase();
    console.log(`expected:  ${expected.toLowerCase()}`);
    console.log(`match:     ${match}`);
    process.exit(match ? 0 : 1);
  }
  process.exit(recovered ? 0 : 1);
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exit(1);
}
