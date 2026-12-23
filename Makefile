.PHONY: diagrams diagrams-check docs-site docs-test migration-test test lint check deny build-windows infra-fmt vm-plan vm-up vm-test vm-down shared-init shared-plan shared-apply

# OpenTofu's azurerm provider needs the subscription; take it from `az login`.
export ARM_SUBSCRIPTION_ID ?= $(shell az account show --query id -o tsv 2>/dev/null)
TOFU ?= tofu -chdir=infra

test:
	cargo test --locked

lint:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings

check: lint test

# Third-party license / advisory policy (needs cargo-deny: brew install cargo-deny)
deny:
	cargo deny check

# Cross-compile the KSP DLL from macOS/Linux
build-windows:
	cargo build --release --locked --target x86_64-pc-windows-gnu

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

# docs/diagrams/*.drawio: sync the light page from the dark page, export <name>.dark.svg and
# <name>.light.svg with Inter embedded (needs the draw.io desktop CLI). diagrams-check needs only Python.
DRAWIO ?= drawio
diagrams:
	DRAWIO="$(DRAWIO)" python3 scripts/diagrams.py export

diagrams-check:
	python3 scripts/diagrams.py check

# Build docs/ as the /ksp section of docs.secotron.eu (checks links, frontmatter, sidebar). Needs Node 24.
docs-site:
	cd ci/docs-site && npm ci --no-audit --no-fund && npm run build

docs-test:
	./scripts/azure/docs-test.sh

migration-test:
	./scripts/azure/migration-test.sh

vm-down:
	$(TOFU) destroy

# Long-lived CI resources (persistent Premium vault with the HSM test keys), never destroyed by
# test runs. Remote state in the CI state account; a maintainer applies it with az login.
SHARED ?= tofu -chdir=infra/shared
STATE_ACCOUNT ?= $(shell az storage account list -g rg-akvksp-ci-state --query "[?tags.purpose=='akv-ksp-ci-state'].name | [0]" -o tsv 2>/dev/null)
export TF_VAR_ci_principal_id ?= $(shell az ad sp list --display-name secotron-akv-ksp-ci --query "[0].id" -o tsv 2>/dev/null)
export TF_VAR_operator_principal_ids ?= ["$(shell az ad signed-in-user show --query id -o tsv 2>/dev/null)"]

shared-init:
	$(SHARED) init -input=false -reconfigure -backend-config=storage_account_name=$(STATE_ACCOUNT)

shared-plan: shared-init
	$(SHARED) plan -input=false

shared-apply: shared-init
	$(SHARED) apply -input=false
