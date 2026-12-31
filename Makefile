# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT

CARGO ?= cargo
INSTALL ?= install
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man/man1
DESTDIR ?=

.PHONY: all check clippy test fmt man man-check install uninstall clean

all: fmt check clippy test

check:
	$(CARGO) check --workspace --all-targets --all-features

clippy:
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings

test:
	$(CARGO) test --workspace --all-features

fmt:
	$(CARGO) fmt --all -- --check

# The page is written by hand, as the program reads its own arguments; the
# test compares it with `agtmls-rs --help`.
man:
	$(CARGO) test --locked -p agtmls-cli --test man

# Installs into an empty folder and checks the page there with man.
man-check:
	rm -rf target/stage
	$(MAKE) DESTDIR=target/stage PREFIX=/usr install
	./scripts/check-man.sh target/stage/usr

install:
	$(CARGO) build --release --locked -p agtmls-cli
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)"
	$(INSTALL) -m 755 target/release/agtmls-rs "$(DESTDIR)$(BINDIR)/agtmls-rs"
	$(INSTALL) -m 644 crates/agtmls-cli/man/agtmls-rs.1 "$(DESTDIR)$(MANDIR)/agtmls-rs.1"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/agtmls-rs" "$(DESTDIR)$(MANDIR)/agtmls-rs.1"

clean:
	$(CARGO) clean
