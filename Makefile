# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

BUILD_DIR := build
PREFIX    := /usr

VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse HEAD 2>/dev/null || echo none)
DATE    := $(shell git log -1 --format=%cI 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
	-X github.com/abundo/portitor/internal/buildinfo.Version=$(VERSION) \
	-X github.com/abundo/portitor/internal/buildinfo.Commit=$(COMMIT) \
	-X github.com/abundo/portitor/internal/buildinfo.Date=$(DATE)

# go install puts it in $(go env GOPATH)/bin, which need not be on PATH.
GORELEASER ?= $(or $(shell command -v goreleaser),$(shell go env GOPATH)/bin/goreleaser)

.PHONY: build portitor-manager portitor-agent frontend release test test-install test-setup typecheck-install lint fmt docs-diagrams book \
	install-agent install-web dev-agent dev-web dev-portal dev-seed \
	lab-up lab-install lab-seed lab-deploy lab-down lab-clean iso iso-test iso-e2e iso-e2e-split iso-e2e-ha iso-e2e-update iso-e2e-split-update test-all release-check clean

build: portitor-manager portitor-agent

portitor-manager portitor-agent:
	go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$@ ./cmd/$@
	ln -sfn portitor-manager $(BUILD_DIR)/portitor-config

frontend:
	cd web/frontend && npm ci && npm run build

# Self-contained portitor-manager with the frontend embedded.
release: frontend
	go build -tags release -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/portitor-manager ./cmd/portitor-manager
	go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/portitor-agent ./cmd/portitor-agent

test: test-install test-setup
	go test ./...

# install.py's logic, with the standard library alone (dev/test_install.py).
test-install:
	python3 -m unittest dev/test_install.py

# portitor-setup's logic (dev/test_setup.py; textual stubbed).
test-setup:
	python3 -m unittest dev/test_setup.py

# install.py's types: mypy (pip install mypy), checked for the oldest Python
# a firewall runs (Debian 12's 3.11). Skipped with a note when not installed.
MYPY ?= mypy
typecheck-install:
	@if command -v $(MYPY) >/dev/null; then \
		$(MYPY) --python-version 3.11 --check-untyped-defs install.py dev/test_install.py; \
	else echo "$(MYPY) not installed: install.py not type-checked (pip install mypy)"; fi

lint: typecheck-install
	go vet ./...
	cd web/frontend && npm run lint
	dev/docs-diagrams.sh --check

# The docs' diagrams: docs/*.d2 into the committed SVGs (d2, d2lang.com).
docs-diagrams:
	dev/docs-diagrams.sh

# The online user guide into build/book and its PDF (Chrome), as a release
# publishes them; python3 -m http.server -d build/book to read it.
book:
	dev/book.sh --pdf

fmt:
	gofmt -w cmd internal models web/*.go
	cd web/frontend && npm run format

# ----- install (run as root) -----

install-agent: portitor-agent
	install -D -m 0755 $(BUILD_DIR)/portitor-agent $(DESTDIR)$(PREFIX)/bin/portitor-agent
	ln -sfn portitor-agent $(DESTDIR)$(PREFIX)/bin/portitor
	install -D -m 0644 deploy/systemd/portitor-agent.service $(DESTDIR)/etc/systemd/system/portitor-agent.service
	install -D -m 0644 deploy/systemd/portitor-early.service $(DESTDIR)/etc/systemd/system/portitor-early.service
	install -D -m 0644 deploy/systemd/portitor-named@.service $(DESTDIR)/etc/systemd/system/portitor-named@.service
	install -D -m 0644 deploy/systemd/portitor-dhcpd@.service $(DESTDIR)/etc/systemd/system/portitor-dhcpd@.service
	install -D -m 0644 deploy/systemd/portitor-chrony@.service $(DESTDIR)/etc/systemd/system/portitor-chrony@.service
	install -D -m 0644 deploy/systemd/portitor-snmpd@.service $(DESTDIR)/etc/systemd/system/portitor-snmpd@.service
	install -D -m 0644 deploy/systemd/portitor-suricata@.service $(DESTDIR)/etc/systemd/system/portitor-suricata@.service
	install -D -m 0644 deploy/systemd/portitor-suricata-app@.service $(DESTDIR)/etc/systemd/system/portitor-suricata-app@.service
	install -D -m 0644 deploy/systemd/portitor-strongswan@.service $(DESTDIR)/etc/systemd/system/portitor-strongswan@.service
	install -D -m 0644 deploy/systemd/portitor-openvpn@.service $(DESTDIR)/etc/systemd/system/portitor-openvpn@.service
	install -D -m 0644 deploy/systemd/portitor-openvpn-udp@.service $(DESTDIR)/etc/systemd/system/portitor-openvpn-udp@.service
	install -D -m 0644 deploy/systemd/portitor-openvpn-tcp@.service $(DESTDIR)/etc/systemd/system/portitor-openvpn-tcp@.service
	install -D -m 0644 deploy/systemd/portitor-conntrackd@.service $(DESTDIR)/etc/systemd/system/portitor-conntrackd@.service
	install -D -m 0644 deploy/systemd/portitor-frr@.service $(DESTDIR)/etc/systemd/system/portitor-frr@.service
	test -e $(DESTDIR)/etc/portitor/agent.yaml || install -D -m 0600 deploy/agent.yaml $(DESTDIR)/etc/portitor/agent.yaml

install-web: release
	install -D -m 0755 $(BUILD_DIR)/portitor-manager $(DESTDIR)$(PREFIX)/bin/portitor-manager
	install -D -m 0644 deploy/systemd/portitor-manager.service $(DESTDIR)/etc/systemd/system/portitor-manager.service
	install -D -m 0644 deploy/systemd/portitor-config.service $(DESTDIR)/etc/systemd/system/portitor-config.service
	ln -sfn portitor-manager $(DESTDIR)$(PREFIX)/bin/portitor-config
	test -e $(DESTDIR)/etc/portitor/manager.yaml || install -D -m 0600 deploy/manager.yaml $(DESTDIR)/etc/portitor/manager.yaml

# ----- development: portitor-config with SQLite in dev/run, a dry-run
# agent, and the portal in front (see DEV.md) -----

dev-agent: portitor-agent
	@test -e dev/run/agent.token || $(BUILD_DIR)/portitor-agent init --host 127.0.0.1 \
		--token-file dev/run/agent.token --tls-cert dev/run/agent.crt --tls-key dev/run/agent.key
	$(BUILD_DIR)/portitor-agent -f dev/agent.yaml start

dev-web: portitor-manager
	mkdir -p dev/run
	$(BUILD_DIR)/portitor-config -f dev/config.yaml migrate
	$(BUILD_DIR)/portitor-config -f dev/config.yaml start

dev-portal: portitor-manager
	$(BUILD_DIR)/portitor-manager -f dev/manager.yaml start

dev-seed: portitor-manager
	echo 'dev-password-123' | $(BUILD_DIR)/portitor-config -f dev/config.yaml createadmin admin
	dev/seed.sh

# ----- lab: real apply in two podman containers (see DEV.md) -----

lab-up lab-install lab-seed lab-deploy lab-down:
	dev/lab/lab.sh $(@:lab-%=%)

# Removes the lab's containers, networks and images, stops iso/vm.sh's virtual
# machines (KEEP=1 of the iso-e2e tests leaves them running) and
# deletes the build directory with their disks.
lab-clean:
	dev/lab/lab.sh clean
	pkill -f '^qemu-system-x86_64 .*$(BUILD_DIR)/vm(-fw|-web|-update)?/disk\.qcow2' || true
	rm -rf $(BUILD_DIR)

# ----- installer ISO from this tree (see DEV.md); build.sh runs make release -----

iso:
	iso/build.sh

# Unattended: erases /dev/vda without asking. For iso/vm.sh only, never real hardware.
iso-test:
	iso/build.sh --test

# Builds a test ISO, installs it in iso/vm.sh's virtual machine and checks the
# first-boot setup, runs the gate test on the ISO's kernel and restores a backup
# on a fresh install (about 15 minutes). KEEP=1 leaves the VM running.
iso-e2e:
	iso/test.sh

# The split setup: the agent and portitor-manager in two virtual machines on a LAN
# of their own; portitor-manager joins the firewall and reaches its agent (about
# 7 minutes). KEEP=1 leaves both running.
iso-e2e-split:
	iso/test-split.sh

# A firewall cluster: primary, secondary and portitor-manager as its witness in
# three virtual machines; the gate held through NIC and namespace changes, agent
# stops and kills, cable cuts (never both open), and a commit's durability
# across a promotion (about 40 minutes). KEEP=1 leaves them running, REUSE=1
# reuses an earlier run's installs, ONLY="..." picks scenarios.
iso-e2e-ha:
	iso/test-ha.sh

# An update from the latest GitHub release (FROM=vX.Y.Z for another) to this
# tree: installs the old release's ISO, checks and deploys, updates with this
# tree's install.py --local, then checks and deploys again. KEEP=1 leaves the
# virtual machine running.
iso-e2e-update:
	iso/test-update.sh $(FROM)

# The same for the split setup, in two virtual machines: install.py on
# portitor-manager's host updates the firewall it serves, then itself. KEEP=1
# leaves both running.
iso-e2e-split-update:
	iso/test-split-update.sh $(FROM)

# Every test there is, unattended, before tagging: about 20 minutes (the lab
# and both ISO tests); stops at the first failure. Needs no tag or CHANGELOG
# section, and runs on an uncommitted tree too.
test-all:
	@out=$$(gofmt -l cmd internal models web/*.go); test -z "$$out" || { echo "not gofmt'ed:"; echo "$$out"; exit 1; } >&2
	cd web/frontend && npm ci && npx prettier --check src/
	$(MAKE) lint test
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...
	cd web/frontend && npm audit --omit=dev
	$(GORELEASER) check
	$(GORELEASER) release --snapshot --clean
	$(MAKE) lab-clean lab-up lab-seed lab-deploy
	$(MAKE) lab-down
	$(MAKE) iso-e2e
	$(MAKE) iso-e2e-split
	@echo "test-all: OK"

# test-all plus what a release needs before its tag is pushed:
# make release-check TAG=v1.2.0.
release-check:
	@test -n "$(TAG)" || { echo "usage: make release-check TAG=vX.Y.Z" >&2; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "working tree is not clean" >&2; exit 1; }
	@! git rev-parse -q --verify "refs/tags/$(TAG)" >/dev/null || { echo "tag $(TAG) already exists" >&2; exit 1; }
	dev/release-notes.sh "$(TAG)" >/dev/null
	$(MAKE) test-all
	@echo "release-check $(TAG): OK. Still by hand: DEV.md's release checklist."

clean:
	rm -rf $(BUILD_DIR)
