// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The manual page `man/agtmls-rs.1` says what the program does.
//!
//! `agtmls-rs` reads its own arguments, so nothing can generate the page. These
//! tests compare it with `agtmls-rs --help`, both ways.

#![allow(missing_docs)]

use std::collections::BTreeSet;
use std::process::Command;

const PAGE: &str = include_str!("../man/agtmls-rs.1");

/// Runs `agtmls-rs` and returns what it prints; it must end with 0 and be
/// silent on the standard error.
fn stdout_of(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_agtmls-rs"))
        .args(args)
        .output()
        .expect("agtmls-rs should run");
    assert!(out.status.success(), "agtmls-rs {args:?}: {out:?}");
    assert!(out.stderr.is_empty(), "agtmls-rs {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// The options that the help text lists, each as it is written there,
/// such as `-h, --help`.
fn options_in_help(help: &str) -> BTreeSet<String> {
    help.lines()
        .skip_while(|line| *line != "options:")
        .filter_map(|line| line.strip_prefix("  "))
        .filter_map(|line| line.split("  ").next())
        .map(str::to_string)
        .collect()
}

/// The commands that the usage lines of the help text name.
fn commands_in_help(help: &str) -> BTreeSet<String> {
    help.lines()
        .filter_map(|line| line.strip_prefix("  agtmls-rs "))
        .filter_map(|line| line.split(' ').next())
        .filter(|word| !word.starts_with('-'))
        .map(str::to_string)
        .collect()
}

/// The lines of one section of the page.
fn section(name: &str) -> Vec<&'static str> {
    PAGE.lines()
        .skip_while(|line| *line != format!(".SH {name}"))
        .skip(1)
        .take_while(|line| !line.starts_with(".SH "))
        .collect()
}

/// What one section of the page lists: the line after each `.TP`,
/// without its fonts.
fn listed_in_page(name: &str) -> BTreeSet<String> {
    section(name)
        .windows(2)
        .filter(|pair| pair[0] == ".TP")
        .map(|pair| plain(pair[1]))
        .collect()
}

/// A line of the page without its fonts and escapes.
fn plain(line: &str) -> String {
    line.replace("\\fB", "")
        .replace("\\fI", "")
        .replace("\\fR", "")
        .replace("\\-", "-")
        .replace("\\(ga", "`")
}

#[test]
fn page_and_help_list_the_same_options() {
    let help = options_in_help(&stdout_of(&["--help"]));
    assert!(help.contains("-h, --help"), "help was: {help:?}");
    assert_eq!(listed_in_page("OPTIONS"), help);
}

#[test]
fn page_and_help_list_the_same_commands() {
    let help = commands_in_help(&stdout_of(&["--help"]));
    assert!(help.contains("digest"), "help was: {help:?}");
    let page: BTreeSet<String> = listed_in_page("COMMANDS")
        .iter()
        .filter_map(|entry| entry.split(' ').next())
        .map(str::to_string)
        .collect();
    assert_eq!(page, help);
}

/// Every option of the usage lines is explained, and the other way round.
#[test]
fn usage_and_options_of_the_help_name_the_same() {
    let help = stdout_of(&["--help"]);
    let (usage, options) = help.split_once("options:").unwrap();
    let long = |text: &str| -> BTreeSet<String> {
        text.split(|c: char| c.is_whitespace() || "[]|,".contains(c))
            .filter(|word| word.starts_with("--"))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(long(usage), long(options));
}

#[test]
fn page_names_the_version_of_the_program() {
    let version = stdout_of(&["--version"]);
    assert_eq!(
        version,
        format!("agtmls-rs {}\n", env!("CARGO_PKG_VERSION"))
    );
    let title = PAGE.lines().find(|l| l.starts_with(".TH ")).unwrap();
    assert!(
        title.contains(&format!("\"{}\"", version.trim_end())),
        "title was: {title}"
    );
}

#[test]
fn a_wrong_command_still_ends_with_2_and_the_usage() {
    let out = Command::new(env!("CARGO_BIN_EXE_agtmls-rs"))
        .arg("nothing")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("usage:\n"));
}
