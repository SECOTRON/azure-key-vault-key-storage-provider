.PHONY: docs-test test lint check deny build-windows infra-fmt vm-plan vm-up vm-test vm-down

# OpenTofu's azurerm provider needs the subscription; take it from `az login`.
export ARM_SUBSCRIPTION_ID ?= $(shell az account show --query id -o tsv 2>/dev/null)
TOFU ?= tofu -chdir=infra

test:
	cargo test

lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings

check: lint test

# Third-party license / advisory policy (needs cargo-deny: brew install cargo-deny)
deny:
	cargo deny check

# Cross-compile the KSP DLL from macOS/Linux
build-windows:
	cargo build --release --target x86_64-pc-windows-gnu

infra-fmt:
	$(TOFU) fmt -check -recursive

# Azure test environment (OpenTofu, local state). vm-up creates billable resources.
vm-plan:
	$(TOFU) init -input=false
	$(TOFU) plan -input=false

vm-up:
	$(TOFU) init -input=false
	$(TOFU) apply

vm-test:
	./scripts/azure/test.sh

docs-test:
	./scripts/azure/docs-test.sh

vm-down:
	$(TOFU) destroy
