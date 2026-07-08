# socks5-rs — convenience targets for install, dev, and CI parity.
#
#   make setup          Install from GitHub release (requires sudo)
#   make setup VERSION=1.0.1
#   make uninstall      Remove service + binary (keeps /var/lib/socks5 data)

.PHONY: help setup install uninstall validate test build release-check dashboard dashboard-build

REPO        ?= zamibd/socks5-rs
VERSION     ?=
ADMIN_PASS  ?=
PROXY_USER  ?=
PROXY_PASS  ?=
SOCKS_PORT  ?= 1080
INSTALL_ARGS = --repo $(REPO) $(if $(VERSION),--version $(VERSION),) \
               $(if $(ADMIN_PASS),--admin-password '$(ADMIN_PASS)',) \
               $(if $(PROXY_USER),--proxy-user $(PROXY_USER),) \
               $(if $(PROXY_PASS),--proxy-password '$(PROXY_PASS)',) \
               --socks-port $(SOCKS_PORT)

help:
	@echo "Targets:"
	@echo "  make setup          Full install from GitHub release (sudo)"
	@echo "  make uninstall      Remove socks5-rs service and binary"
	@echo "  make validate       Validate local config.yaml"
	@echo "  make test           Run test suite"
	@echo "  make build          Release build"
	@echo "  make dashboard      Build Vue admin dashboard (dashboard/dist)"
	@echo ""
	@echo "Install variables:"
	@echo "  VERSION=1.0.1 ADMIN_PASS=secret PROXY_USER=alice make setup"

setup install:
	@test -f ./install.sh || (echo "install.sh not found"; exit 1)
	chmod +x ./install.sh
	sudo ./install.sh $(INSTALL_ARGS)

uninstall:
	@if [ "$$(uname -s)" = "Linux" ]; then \
	  sudo systemctl disable --now socks5-rs 2>/dev/null || true; \
	  sudo rm -f /etc/systemd/system/socks5-rs.service; \
	  sudo systemctl daemon-reload; \
	elif [ "$$(uname -s)" = "Darwin" ]; then \
	  sudo launchctl bootout system/com.socks5-rs.server 2>/dev/null || true; \
	  sudo rm -f /Library/LaunchDaemons/com.socks5-rs.server.plist; \
	fi
	sudo rm -f /usr/local/bin/socks5-rs
	@echo "Binary and service removed. Data kept in /var/lib/socks5 and /etc/socks5."

validate:
	cargo run --bin socks5-rs -- --config config.yaml validate-config

test:
	cargo test --all-features

build:
	cargo build --release --locked

dashboard dashboard-build:
	cd dashboard && npm install && npm run build

release-check:
	cargo fmt --check
	cargo clippy --all-targets --all-features -- -D warnings
	cargo test --all-features --locked
