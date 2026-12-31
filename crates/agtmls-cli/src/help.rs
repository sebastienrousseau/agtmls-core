// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The help text. `tests/man.rs` compares it with `man/agtmls-rs.1`.

/// How each command is called, for `--help` and for a usage error.
pub const USAGE: &str = "\
usage:
  agtmls-rs digest <skill-dir>
  agtmls-rs audit  <path> --rules <dir> [--json] [--pedantic]
  agtmls-rs manifest <skill-dir> [--json]
  agtmls-rs attest <manifest|capabilities> <skill-dir> --name <skill> --rules <dir>
                          [--digest sha256:<hex>]
  agtmls-rs verify <target> --agent <claude|codex|antigravity|aider> [--json]
                          [--registry <dir> [--signatures] [--allowed-signers <file>]]
                          [--verify-time YYYYMMDD]
  agtmls-rs signature <file> --sig <file> --allowed-signers <file> --namespace <ns>
                          [--verify-time YYYYMMDD] [--json]
  agtmls-rs advisories <feed> --allowed-signers <file> --lockfile <file>
                          [--sig <file>] [--verify-time YYYYMMDD] [--json]
  agtmls-rs --help | --version";

/// What each option means, for `--help`.
pub const OPTIONS: &str = "\
options:
  --agent <name>            the agent the skills are installed for (claude)
  --allowed-signers <file>  the keys that may sign
  --digest sha256:<hex>     the digest that the attestation names
  --json                    print JSON
  --lockfile <file>         the lockfile that names the installed skills
  --name <skill>            the name of the skill
  --namespace <ns>          what the signature was made for
  --pedantic                also report harmless invisible characters
  --registry <dir>          the registry with the index and the advisories
  --rules <dir>             the rules, such as agtmls-spec/rules
  --sig <file>              the signature
  --signatures              require a signed index
  --verify-time YYYYMMDD    judge signatures as on this day
  -h, --help                print this help
  -V, --version             print the version";
