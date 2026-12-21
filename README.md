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
<a href="https://github.com/action-state-group/capsule-evidence">capsule-evidence</a>.
To verify records, ask for records or implement the spec, start with
<a href="#verify-a-capsule-in-one-minute">Verify a capsule in one minute</a>.</p>
<p align="center">Coming from the AAIF post on NIST's agent identity tenets? Start at <a href="https://agentactioncapsule.org/nist-agent-identity">agentactioncapsule.org/nist-agent-identity</a>.</p>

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
| [scitt-cose](https://github.com/action-state-group/scitt-cose) | **VERIFY, SHOW.** Lower-level plumbing: use it directly only when you build your own receipt layer. A transparency log's receipt that a record is included in it: a COSE Receipt (RFC 9942), as used in SCITT (RFC 9943), and a viewer for the records. |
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
| [`scripts/`](scripts/) | repository checks (scripts/check.sh runs CI's workflows locally; [AGENTS.md](AGENTS.md#before-every-push) lists the checks it skips) |
| [`LICENSE`](LICENSE) | BCP 78/79 for the specification; Revised BSD for code components, except the Apache-2.0 paths listed in [LICENSING.md](LICENSING.md) section 3 |
| [`NOTICE`](NOTICE) | attribution + neutrality intent |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | IETF process (BCP 78/79), DCO, scope gates |
| [`GOVERNANCE.md`](GOVERNANCE.md) | how the project is run; MAINTAINERS.md lists the maintainers |
| [`RELEASING.md`](RELEASING.md) | how the Python, TypeScript, Go and Rust packages are released |
| [`SECURITY.md`](SECURITY.md) | private vulnerability reporting |

Maintainer and IETF notes (relationship to the other repositories, CPB, the transparency-layer design, interop and building the draft) are in [docs/maintainers-and-ietf.md](docs/maintainers-and-ietf.md).

## Relationship to scitt-cose

Moved to [docs/maintainers-and-ietf.md](docs/maintainers-and-ietf.md#relationship-to-scitt-cose).

<a name="relationship-to-the-producer-capsule-evidence-formerly-capsule-emit"></a>

## Relationship to the producer (`capsule-evidence`)

Moved to [docs/maintainers-and-ietf.md](docs/maintainers-and-ietf.md#relationship-to-the-producer-capsule-evidence).

## CPB (Canonicalization Declaration)

Moved to [docs/maintainers-and-ietf.md](docs/maintainers-and-ietf.md#cpb-canonicalization-declaration).

## Transparency-layer design — VDS-agnostic

Moved to [docs/maintainers-and-ietf.md](docs/maintainers-and-ietf.md#transparency-layer-design--vds-agnostic).

## Interop & independent implementations

Moved to [docs/maintainers-and-ietf.md](docs/maintainers-and-ietf.md#interop--independent-implementations).

## Building the draft

Moved to [docs/maintainers-and-ietf.md](docs/maintainers-and-ietf.md#building-the-draft).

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
