# Vendored ACP schema

These files are unmodified copies from the Agentic Commerce Protocol. They are Apache-2.0, under
the `LICENSE` and `NOTICE` files next to this README, and are not covered by this repository's
BSD-3-Clause license (`LICENSING.md`, section 3).

| | |
|---|---|
| Source | <https://github.com/agentic-commerce-protocol/agentic-commerce-protocol>, `spec/2026-04-17/json-schema/schema.agentic_checkout.json` (JS-CHK in `spec/adapters/acp-v0.md`) |
| Commit | `7fdd78df677a94dce04c770644b0fbbb1401272b`, the commit `spec/adapters/acp-v0.md` pins |
| Digests | `SHA256SUMS` (`shasum -a 256`, run in this directory): every file here except this README |

`schemas/check_ucp_extension_examples.py` checks `SHA256SUMS` before it loads the schema. It then
validates the ACP messages of the UCP extension example (`docs/interop/ucp-extension.md`,
section 15) against it twice: as published, where ACP rejects the extension's member and nothing
else, and with the member's location admitted, where they pass. An order event's `data` is
validated against `$defs/Order`, with the members OAS-WH's `EventDataOrder` also requires checked
by the checker itself.

To refresh, check out the commit above and copy the file again. Change the commit here, in
`spec/adapters/acp-v0.md`'s pin and in the checker together.
