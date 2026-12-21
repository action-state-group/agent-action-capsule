# Agent Action Capsule: maintainer and IETF notes

These sections were in the [README](../README.md) until 2026-12-21. They were edited on the way here, compared with the README before the move:

- "Relationship to the producer": the heading no longer says "formerly `capsule-emit`" (the old anchor still works, and the text says it); the conformance line now names the Rust verifier and its `rust-conformance` CI job.
- "Transparency-layer design": the ASCII diagram is redrawn narrower, with the same boxes and labels, so it fits a phone screen.
- "Interop & independent implementations": "covers roughly a dozen rows across two tiers" is now "has two tiers". Since #1058, the text says which rows still lack a public artifact, and NANDA/MIT is no longer listed as independent: its integration was written by this project.
- "Building the draft": the same commands, one per line, with the comments above them. Since #1058 the build line puts the venv's `xml2rfc` on `PATH`, which `make` needs, and runs `make rebuild`, since a plain `make` after a clone builds nothing.
- Two relative links are adjusted for the new path.

## Relationship to scitt-cose

This profile builds **on top of** the neutral substrate in
[`action-state-group/scitt-cose`](https://github.com/action-state-group/scitt-cose):
that package verifies *anyone's* SCITT Signed Statements and COSE Receipts and
treats the statement payload as **opaque bytes**, with no profile baked in. The
AAC registration statement uses those opaque bytes for the raw 32-byte Capsule
ID. A Producer Envelope is a separate, narrower COSE_Sign1 profile and is not
itself an RFC 9943 Signed Statement. This repository adds both exact profiles,
the Capsule-ID match, and Capsule-domain checks. Generic SCITT registration,
Receipt, and inclusion-proof verification remain substrate concerns.

<a name="relationship-to-the-producer-capsule-evidence-formerly-capsule-emit"></a>

## Relationship to the producer (`capsule-evidence`)

This repository owns the public protocol contract: specification, registries,
canonicalization, verification helpers, and shared conformance vectors. The
producer layer — the one-call `seal()` on-ramp that mints Capsules from a live
agent, plus its framework adapters — lives in
[`action-state-group/capsule-evidence`](https://github.com/action-state-group/capsule-evidence)
(formerly `capsule-emit`).
The producer consumes this repository's contract; this repository does not depend
on the producer. The `go/`, `ts/` and `rust/` implementations here are checked
against the Python reference on the same committed `vectors/` tree: CI runs
Python, Go and TypeScript over it together, and the Rust verifier runs it in its
own `rust-conformance` job ([`conformance.yml`](../.github/workflows/conformance.yml)).

## CPB (Canonicalization Declaration)

Agent Action Capsule is one payload profile that uses **CPB**,
[`draft-mih-sokolov-scitt-payload-binding-06`](https://datatracker.ietf.org/doc/draft-mih-sokolov-scitt-payload-binding/)
("Canonicalization Declaration for SCITT Signed Statements"). A Capsule declares
the canonicalization behind its derived identifier (`jcs`), named in the
Canonicalization Algorithm Registry that CPB asks IANA to create. CPB keeps no
registry of payload classes or artifact types, so a Capsule is declared under
CPB, not registered in it.
CPB's source and companion interop record live in
**[action-state-group/scitt-payload-binding](https://github.com/action-state-group/scitt-payload-binding)**.

## Transparency-layer design — VDS-agnostic

The Capsule is signer-independent. A Producer Envelope authenticates the raw
32-byte Capsule ID. A distinct RFC 9943 Signed Statement registers that same ID
with SCITT because RFC 9943 requires protected CWT claims that the intentionally
minimal Producer Envelope does not contain.

Verification is split into Capsule Class 1, per-envelope cryptographic
verification, caller-defined signer authorization, and optional Receipt
verification. Merkle trees, Merkle mountains, and other VDS choices live only
behind the SCITT registration boundary. They do not participate in Capsule
construction or identity.

```
+--------------------------------------+
| Producer Envelope                    |
| (COSE_Sign1, tag 18)                 |
| <- independent signer                |
| protected: { alg=-8, content_type,   |
|              kid=raw key }           |
| payload:   raw 32-byte Capsule ID    |
+--------------------------------------+
    |  verifies independently
    |
+--------------------------------------+
| SCITT Signed Statement (RFC 9943)    |
| <- separate registrar                |
| protected: { alg, content_type, kid, |
|              CWT claims }            |
| payload:   same raw 32-byte          |
|            Capsule ID                |
+--------------------------------------+
    |  (submitted to a
    |   Transparency Service)
    v
+--------------------------------------+
| SCITT Receipt                        |
| (COSE_Sign1, TS-minted)              |
| <- what the TS adds                  |
| protected:   { alg, vds=1 }          |
|              vds 1: RFC9162_SHA256   |
| unprotected: { vdp:                  |
|                { inclusion_proof } } |
| payload:     Merkle root (detached)  |
+--------------------------------------+
    |
    v
Transparent Statement =
  SCITT Signed Statement + Receipt(s)
```

The producer (`capsule-evidence`) creates Capsules and Producer Envelopes. It has no
opinion on VDS selection. Registration tooling creates the RFC 9943 statement. The
Receipt's `vds` header is the Transparency Service's choice.

**RFC9162_SHA256 (vds=1)** is the current default — the VDS that
RFC 9942 itself registers, and the profile implemented in
`scitt-cose` (both `build_receipt` and `verify_receipt`).

**CCF (Microsoft Confidential Consortium Framework)** emits receipts with
**`vds=2`** (its `ccf.v1` Merkle format), first tested here against
`scitt-ccf-ledger v7.0.6` (2026-06-26). `scitt-cose`'s `verify_receipt` reads
`vds=1` and `vds=2` (see its README). Either way the Capsule and the Signed
Statement are unchanged: a VDS is a Receipt-layer choice, and the capsule format
does not require CCF or any other VDS. The protocol is the same across
Transparency Services; their trust models are not, and a relying party chooses
which Transparency Services it accepts.

## Interop & independent implementations

[`INTEROP.md`](../INTEROP.md) is the registry of record for cross-implementation
runs and third-party verification events as of IETF 126 (Vienna, Jul 2026). It
has two tiers:

**Independent implementations** (different organization, independently written
codebase): EMILIA Protocol (Schrock), Tyche Institute (Sokolov), Microsoft/CCF
(Chamayou), Songbo Bu, GlyphZero, APS, COSA, GAR, and VeritasChain.
Each `ran & verified` row links a public artifact as its evidence: a PR, an
issue, a release tag, a datatracker entry or a log entry. Two of the rows named
above are not yet `ran & verified`: COSA's is `ran — artifact pending`, and
VeritasChain's is `agreed — scheduled`. "Ran and
verified" means the result is on the public record; a link to a digest or PR is
the evidence, not a name.

NANDA/MIT is not an independent implementation: its integration was written by
this project, merged into projnanda/nandatown on 2026-07-15 and is not on that
repository's current main (see
[`IMPLEMENTATIONS.md`](../IMPLEMENTATIONS.md#1-merged-upstream)).

**Same-team ports** (the Python reference plus conforming Go, TypeScript and
Rust implementations): all four track the same frozen conformance vectors and are
cross-checked in CI; they are not claimed as third-party implementations.

The INTEROP.md table includes additional rows marked `agreed — scheduled` (runs
coordinated, artifact exchange pending) and one row marked `HOLD` (PermitReceipt
— wording fixed by agreement with the owner). Scheduled and HOLD rows are not
counted as completed runs.

## Building the draft

```bash
# One-time toolchain
gem install kramdown-rfc
python3 -m venv ~/.venvs/x2r
~/.venvs/x2r/bin/pip install \
  xml2rfc==3.34.1

# Build (from spec/), with the venv's
# xml2rfc on PATH. After a clone or
# checkout plain make builds nothing;
# rebuild forces md -> xml -> txt
cd spec
PATH="$HOME/.venvs/x2r/bin:$PATH" \
  make rebuild

# Expected residuals only
# (RFC 8785 downref, BCP14, UTF-8)
make idnits
```

kramdown-rfc emits RFCXML **v2**; the committed `.xml` is RFCXML **v3** (RFC 7991).
The Makefile converts with `xml2rfc --v2v3` — see `spec/Makefile`.
