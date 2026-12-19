# ERC-8004 carrier on Base Sepolia (EXPERIMENTAL)

`erc8004_carrier.py` shows the fourth carrier of
[`spec/bindings/evidence-commitment-carriers-v0.md`](../../spec/bindings/evidence-commitment-carriers-v0.md)
(§5.4) on a public testnet. It registers one agent on the ERC-8004 Identity Registry on Base Sepolia,
`eip155:84532:0x8004A818BFB912233c491871b3d84c89A494BD9e`, with a registration file whose `services[]`
lists an `evidence-commitment` entry. It then resolves an agent from its `agentId` to a verified
commitment.

```bash
uv run erc8004_carrier.py register --key-file KEY.json --commitment-url URL
uv run erc8004_carrier.py resolve --agent-id N [--counterparty-key HEX] [--checkpoint-key HEX]...
```

- **`register`.** It calls the registry's `register()`, which assigns the `agentId`. It then calls
  `setAgentURI()` with the registration file as a base64 `data:` URI, so the whole file is on chain.
  The file's `registrations[]` names that `agentId`. It has no `supportedTrust` (§5.4).
- **`KEY.json`.** It is `{"address", "private_key"}` for a testnet-only key holding Base Sepolia ETH
  for gas. The two transactions cost a few millionths of an ETH. Use a key that holds nothing on any
  other chain: an EVM key controls the same address on mainnet too. The key is never printed.
- **`resolve`.** It prints each hop: `tokenURI`, the registration file, the registrations check and
  the entry's form (V0), the commitment octets and digest (V1), the signature (V2) and the staples
  (V3). With `capsulectl` on `PATH` (the install block in the
  [ERC-8183 example](../erc8183-base-sepolia/README.md) gets it), it then runs
  `capsulectl verify --history` on the commitment, which checks each stapled `history_card/1` and
  its checkpoint chain. V5, the key binding, needs a signed answer from the node, so it is not shown.
  It follows only a `data:` or `https:` *agentURI* and an `https:` endpoint; it stops on an `ipfs:`
  *agentURI* or a `nostr:` endpoint, which §5.4 allows but this example does not fetch.
- **The keys are yours.** `--counterparty-key` is the key you hold for the node and `--checkpoint-key`
  is a log key you accept, each as 64 lowercase hex characters. Get them outside the carrier: without
  them the sender and checkpoint key checks are `NOT_CHECKED`.
- **`NOT_ACCEPTED` is the expected verdict.** A commitment staples a card with no request, so its
  `request_binding` is `NOT_PRESENT` and `capsulectl` does not accept it, even with your keys and with
  every other check passing: the card checks out, but it was not sent in answer to a request of yours.
  A failed check is listed under its staple, in `staples[].findings`, and shows `FAIL` in
  `properties`; the top-level `findings` repeats it, prefixed `staples[N]: `. A fresh card needs its
  own request to the node.
- **Exit status.** `resolve` exits with `capsulectl`'s status. For a commitment's staple that is 3, the
  expected outcome, when nothing failed: either every check passes except `request_binding`
  (`NOT_PRESENT`) and `caller_invariance` (`NOT_CHECKED`), or a key was not given and the checks that
  could not run are named. A failed check or missing evidence exits 1, and a malformed key exits 2. A
  failed hop before `capsulectl` exits 1. Without `capsulectl`, or for an `evidence-commitment/0` it
  does not read, `resolve` also exits 3: nothing failed, but the cards were not checked, so read the
  `history cards` hop to tell the two apart. `digest_mismatch` at V1 means a stale pointer: it is
  printed, and the octets are still verified.
- **A failed second transaction.** If `setAgentURI()` fails after `register()` succeeded, rerun
  `register` with `--agent-id` set to the printed id: it sends only `setAgentURI()`.

Only the Identity Registry is used, never the Reputation or Validation Registry. Run it on Base
Sepolia only, and never on mainnet. The vectors in `vectors/adapters/evidence-commitment-carriers/`
read no chain; this example is the only part that does.
