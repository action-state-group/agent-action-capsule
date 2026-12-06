# Vendored UCP schemas

These files are unmodified copies of JSON Schemas from the Universal Commerce Protocol. They are
Apache-2.0, under the `LICENSE` file next to this README, and are not covered by this
repository's BSD-3-Clause license (`LICENSING.md`, section 3).

| | |
|---|---|
| Source | <https://github.com/Universal-Commerce-Protocol/ucp>, `source/schemas/` |
| Commit | `87dd4b1fcff9105d68173120897237fa784c74ef` (release `v2026-08-25`, tag since re-pointed upstream to this commit; pin by commit, not by tag) |
| Files | the reference closure of `shopping/checkout.json`, `shopping/order.json`, `common/payment_ap2_mandate.json` and `profile.json`, at their upstream paths under `schemas/` |
| Digests | `SHA256SUMS` (`shasum -a 256`, run in this directory): every file here except this README |

`schemas/check_ucp_extension_examples.py` checks `SHA256SUMS` before it loads any file here. It
then validates the UCP extension example (`docs/interop/ucp-extension.md`) offline with
`ucp-schema` 1.4.1, mapping `https://ucp.dev/2026-08-25/schemas/` to a copy of this directory's `schemas/`.

To refresh, check out the commit above and copy the same closure again. Change the commit here,
in the design note and in the checker together.
