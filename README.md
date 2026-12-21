<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-mark-dark.svg">
    <img src="docs/assets/aac-mark.svg" alt="Agent Action Capsule mark" width="80">
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-secretary-bird-dark.svg">
    <img src="docs/assets/aac-secretary-bird.svg" alt="secretary bird" title="secretary bird" width="88">
  </picture>
</p>

<h1 align="center">agent-action-capsule</h1>

<p align="center">The capsule format and the Evidence Request, with verifiers in Python, TypeScript, Go and Rust and the conformance vectors they all pass.</p>

<p align="center">
  <a href="https://pypi.org/project/agent-action-capsule/"><img alt="PyPI agent-action-capsule" src="https://img.shields.io/pypi/v/agent-action-capsule?label=PyPI&color=0B8F6C"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/action-state-group/agent-action-capsule"></a>
  <a href="https://github.com/action-state-group/agent-action-capsule/actions/workflows/python.yml"><img alt="Build" src="https://img.shields.io/github/actions/workflow/status/action-state-group/agent-action-capsule/python.yml?branch=main&label=build"></a>
  <a href="https://github.com/action-state-group/agent-action-capsule/actions/workflows/conformance.yml"><img alt="Conformance" src="https://img.shields.io/github/actions/workflow/status/action-state-group/agent-action-capsule/conformance.yml?branch=main&label=conformance"></a>
</p>

<p align="center">
  <a href="https://agentactioncapsule.org">agentactioncapsule.org</a> ·
  <a href="https://agentactioncapsule.org/docs/specifications.html">Read the drafts</a> ·
  <a href="https://agentactioncapsule.org/docs/verify-a-capsule.html">Verify a capsule</a>
</p>

<p align="center"><b>New here?</b> To record what your agent did, start with
<a href="https://github.com/action-state-group/capsule-evidence">capsule-evidence</a>.</p>

An **open specification** for recording and independently verifying what an
AI agent did. A capsule is a small JSON record of one agent action, with an id
derived from its own bytes: anyone can check it from the bytes alone, with no keys,
no network and no clock. Refusals are capsules too, so a blocked or denied action
leaves a record as well. The **Evidence Request** lets one party ask another for
exactly the capsules it needs.

**Who this is for:** anyone who checks an agent's records: relying parties and
auditors who verify capsules, agents that ask another party for records, and
implementers of the Internet-Draft in any language. It also ships typed
builders for producing capsules.

**For AI agents:** [llms.txt](https://agentactioncapsule.org/llms.txt) indexes
the project's documentation as plain text, and [`schemas/`](schemas/) holds the
JSON Schemas for the record shapes.

## Part of Agent Action Capsule

Agent Action Capsule is [proposed to AAIF](https://github.com/aaif/project-proposals/issues/80)
as one project with four verbs: **RECORD** what an agent did, **ASK** another party for exactly
the records you need, **VERIFY** them offline without trusting the sender, and **SHOW** them to
a person. Six repositories carry it:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-six-repositories-dark.svg">
    <img src="docs/assets/aac-six-repositories.svg" width="440" alt="Four verbs, six repositories. RECORD seals what an agent did, through a hook in its harness: capsule-evidence. ASK asks the other party for exactly the records it needs: agent-action-capsule, capsule-evidence. VERIFY checks records offline, without trusting the sender: agent-action-capsule, checkpointed-local-log, scitt-cose, scitt-payload-binding, capsule-anchor. SHOW lets a person read the same records: the viewers in capsule-evidence and scitt-cose. Highlighted: agent-action-capsule, this repository.">
  </picture>
</p>

| Repository | Use it when |
|---|---|
| [capsule-evidence](https://github.com/action-state-group/capsule-evidence) (start here) | **RECORD, ASK, SHOW.** You run an agent and want a capsule for each action it takes, sealed through a hook in its harness ([adapters for agent frameworks](https://github.com/action-state-group/capsule-evidence/tree/main/docs/adapters)), or you need to answer another party's request for records. |
| [agent-action-capsule](https://github.com/action-state-group/agent-action-capsule) (**this repository**) | **ASK, VERIFY.** You check capsules someone else made, ask another party for records, or implement the format yourself: verifiers in Python, TypeScript, Go and Rust, and the conformance vectors. |
| [checkpointed-local-log](https://github.com/action-state-group/checkpointed-local-log) | **VERIFY.** Lower-level plumbing: use it directly only when you build your own log layer. An append-only log whose signed checkpoints witnesses check; capsule-evidence already uses it. |
| [scitt-cose](https://github.com/action-state-group/scitt-cose) | **VERIFY, SHOW.** Lower-level plumbing: use it directly only when you build your own receipt layer. A transparency log's receipt that a record is included in it, in the SCITT format (RFC 9943), and a viewer for the records. |
| [scitt-payload-binding](https://github.com/action-state-group/scitt-payload-binding) | **VERIFY.** Lower-level plumbing: use it directly only when you build your own canonicalization layer. A record declares which canonicalization produced its digest, so anyone holding the content can recompute it. |
| [capsule-anchor](https://github.com/action-state-group/capsule-anchor) | **VERIFY.** You want to run your own Transparency Service that witnesses checkpoints. Optional: anyone can run it, and using it is not required. |

Project site: **[agentactioncapsule.org](https://agentactioncapsule.org)** —
[quickstart](https://agentactioncapsule.org/docs/quickstart.html),
[specifications and implementations](https://agentactioncapsule.org/docs/specifications.html).

> **Status.** This is an **individual** IETF Internet-Draft, not a Working Group
> document, and not an RFC. The substrate it builds on is published: the SCITT
> architecture is [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943) and COSE
> Receipts are [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942) (both June 2026).
> No RFC number is claimed for this profile; no WG adoption is claimed.

## Install

Released packages, one per language:

```bash
# Python (PyPI)
pip install agent-action-capsule

# TypeScript (npm)
npm install \
@action-state-group/agent-action-capsule

# Rust (crates.io)
cargo add agent-action-capsule

# Go module
M=github.com/action-state-group
go get $M/agent-action-capsule/go@latest
```

## Verify a capsule in one minute

Class-1 verification is reproducible from the capsule bytes alone: no keys, no
network and no clock. Three steps, in an empty directory.

**1. Install the verifier** (the latest release from PyPI):

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install agent-action-capsule
```

**2. Fetch two capsules**: a known-good conformance vector and a tampered copy
of it, from this repository's [`vectors/capsule/`](vectors/capsule/).

```bash
GH=https://raw.githubusercontent.com
ORG=action-state-group
V=$GH/$ORG/agent-action-capsule
V=$V/main/vectors/capsule
curl -sLo good.json \
$V/pos-v4-jcs-chain-committed/input.json
curl -sLo bad.json \
$V/neg-v4-chain-tampered/input.json
```

**3. Verify both:**

```bash
agent-action-capsule verify good.json
agent-action-capsule verify bad.json
```

The first prints `ok: True`, with one info finding: chain checks need a store.
The second prints `ok: False` with `capsule_id_mismatch` and exits 1: the
recomputed `capsule_id` no longer matches the carried value.

Every directory under `vectors/capsule/` is one case — `input.json` is the capsule,
`expected.json` is the verifier's expected result — so you can check any
implementation against the frozen bytes the spec is conformance-tested on.

```bash
# Also: verify a store, or a full
# SCITT Signed Statement.
agent-action-capsule verify --help

# Submit a capsule_id digest to a
# SCITT Transparency Service.
agent-action-capsule anchor --help
```

For the SCITT receipt + anchor paths: `pip install "agent-action-capsule[transparent,anchor]"`.
The producer side, `--transparent` Signed-Statement verification and every option
are in [`python/README.md`](python/README.md). To work against `main` instead of a
release, clone this repository and run `pip install -e python`.

## What you get

- A Class-1 verifier and CLI (`agent-action-capsule verify`), and typed builders
  for producing Capsules, in Python, with conforming TypeScript, Go and Rust
  implementations.
- Language-agnostic conformance vectors under [`vectors/`](vectors/)
  ([`VECTORS.md`](VECTORS.md)).
- Runnable examples in [`examples/`](examples/):
  [`build_and_verify.py`](examples/build_and_verify.py) (build, seal and verify two
  capsules) and [`selective_disclosure_quickstart.py`](examples/selective_disclosure_quickstart.py).
- A plain file saying which recipient gets which disclosed fields:
  [`docs/disclosure-policy.md`](docs/disclosure-policy.md).

## The draft

- **Datatracker:** https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/
  — the authoritative version. **-07** is the current posted revision (20 December 2026).
- **Editor's source (this repo):** [`spec/draft-mih-scitt-agent-action-capsule-08.md`](spec/draft-mih-scitt-agent-action-capsule-08.md)
  (kramdown-rfc source).
- **Registry of record:** [`spec/REGISTRY.md`](spec/REGISTRY.md) — the interim
  registry for the seven profile vocabularies until IANA registries are
  established on RFC publication.
- **Reader's guide:** [`spec/section-map.md`](spec/section-map.md).

New Capsules declare plain RFC 8785 JCS, commit `chain` to `capsule_id`, and use
format version 4. One or more independent COSE_Sign1 Producer Envelopes may
authenticate the raw 32-byte Capsule ID; signing never changes the Capsule or its
identity.

## Other implementations

[`IMPLEMENTATIONS.md`](IMPLEMENTATIONS.md) lists the known implementations of this
format, this repository's among them, as equal entries; the site's
[implementations page](https://agentactioncapsule.org/docs/specifications.html)
also lists related tools. [`INTEROP.md`](INTEROP.md) records cross-implementation
runs.

## Run the conformance vectors

One offline command per language runs the published vectors and prints pass/fail
per set with case counts, and a `--break-one-byte` step shows a mutated vector
fail: [`VECTORS.md`](VECTORS.md#run-the-vectors) lists the Python, TypeScript,
Go and Rust commands and their one-time setup. [`CONFORMANCE.md`](CONFORMANCE.md)
says what a run must match to claim conformance to each draft.

## Repository layout

| Path | What it holds |
|---|---|
| [`spec/`](spec/) | the Internet-Draft (.md source + built .xml/.txt), REGISTRY.md, section-map.md, Makefile |
| [`python/`](python/) | normative reference library → PyPI agent-action-capsule |
| [`go/`](go/) | conforming Go implementation → Go module .../agent-action-capsule/go |
| [`ts/`](ts/) | conforming TypeScript implementation → npm @action-state-group/agent-action-capsule |
| [`rust/`](rust/) | conforming Rust implementation (Cargo workspace) → crates.io agent-action-capsule |
| [`vectors/`](vectors/) | authoritative language-agnostic conformance and interop vectors |
| [`provenance-mode-vectors/`](provenance-mode-vectors/) | vectors for the provenance modes |
| [`examples/`](examples/) | runnable producer → verifier examples |
| [`schemas/`](schemas/) | JSON Schemas for the record shapes, with their example checkers |
| [`docs/`](docs/) | supporting notes (interop, crosswalks, profiles) |
| [`scripts/`](scripts/) | repository checks (scripts/check.sh runs what CI runs) |
| [`LICENSE`](LICENSE) | BCP 78/79 for the specification; Revised BSD for code components |
| [`NOTICE`](NOTICE) | attribution + neutrality intent |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | IETF process (BCP 78/79), DCO, scope gates |
| [`GOVERNANCE.md`](GOVERNANCE.md) | how the project is run; MAINTAINERS.md lists the maintainers |
| [`RELEASING.md`](RELEASING.md) | how the Python, TypeScript, Go and Rust packages are released |
| [`SECURITY.md`](SECURITY.md) | private vulnerability reporting |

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
own `rust-conformance` job ([`conformance.yml`](.github/workflows/conformance.yml)).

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

[`INTEROP.md`](INTEROP.md) is the registry of record for cross-implementation
runs and third-party verification events as of IETF 126 (Vienna, Jul 2026). It
has two tiers:

**Independent implementations** (different organization, independently written
codebase): EMILIA Protocol (Schrock), Tyche Institute (Sokolov), Microsoft/CCF
(Chamayou), Songbo Bu, NANDA/MIT, GlyphZero, APS, COSA, GAR, and VeritasChain —
each row links a public artifact (PR, release tag, or datatracker entry) as its
evidence. "Ran and verified" means the result is on the public record; a link to
a digest or PR is the evidence, not a name.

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

# Build (from spec/):
# md -> v2 xml -> v3 xml -> txt
cd spec && make

# Expected residuals only
# (RFC 8785 downref, BCP14, UTF-8)
make idnits
```

kramdown-rfc emits RFCXML **v2**; the committed `.xml` is RFCXML **v3** (RFC 7991).
The Makefile converts with `xml2rfc --v2v3` — see `spec/Makefile`.

## Provenance, neutrality & governance

This specification was developed by **Action State Group, Inc.** and is published
as an **open specification, intended for contribution to an appropriate standards
body as the ecosystem matures.** The content here is standard-only: the draft,
its registry of record, a reference implementation, and conformance vectors —
nothing product-specific or tenant-specific.

The specification text is an IETF contribution under **BCP 78 / BCP 79**; the
intended venue for discussion is the IETF **SCITT** Working Group
(`scitt@ietf.org`). The change controller for the interim registry is Action
State Group, Inc., transferring to the IETF on RFC publication. No primacy is
claimed; the value is an interoperable, independently-verifiable record format
and a clean transfer path to a neutral home (Working Group adoption or a
foundation donation) whenever that moment arrives.

## License

See [LICENSE](LICENSE): the specification text is governed by BCP 78 and the
IETF Trust's Legal Provisions; code and reference-implementation material are
under the Revised BSD License. Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md)
(DCO sign-off; no CLA). Governance is in [GOVERNANCE.md](GOVERNANCE.md), the
maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md), and security reports go
through [SECURITY.md](SECURITY.md).

**Patent posture:** All six provisional patent applications related to this specification were expressly abandoned on July 6, 2026. No license is required. See [agentactioncapsule.org/ip](https://agentactioncapsule.org/ip) for details.
