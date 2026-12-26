<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Policies

## Toolchain Floor

MSRV is pinned at Rust `1.89.0` in `Cargo.toml` and proven on every PR by the `MSRV floor` CI job.

## Dependency Discipline

Minimal audited crates (`serde`, `serde_json`, `regex`, `sha2`, `toml`, `unicode-normalization`), gated by `cargo-deny` and `cargo-audit` in CI.

## Versioning and Support

- Releases follow the strict `0.0.x` patch line in lockstep across all eight
  AgtMLS family repositories (`agtmls`, `agtmls-spec`, `agtmls-core`,
  `agtmls-wasm`, `agtmls-action`, `agtmls-lsp`, `agtmls-mcp`,
  `agtmls-scorecard`).
- Security issues are handled privately per [`SECURITY.md`](../SECURITY.md).
- Dual-licensed under Apache-2.0 OR MIT with SPDX headers and `REUSE.toml`.
