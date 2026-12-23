.PHONY: diagrams diagrams-check docs-site docs-test migration-test test lint check shellcheck pester tofu-fmt deny build-windows infra-fmt vm-plan vm-up vm-test vm-down shared-init shared-plan shared-apply

# OpenTofu's azurerm provider needs the subscription; take it from `az login`.
export ARM_SUBSCRIPTION_ID ?= $(shell az account show --query id -o tsv 2>/dev/null)
TOFU ?= tofu -chdir=infra

test:
	cargo test --locked

lint:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings

# shellcheck, pester and tofu-fmt skip with a message when their tool is missing, so `make
# check` works on a machine with only the Rust toolchain; CI runs all of them for real.
check: lint test shellcheck pester tofu-fmt

shellcheck:
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck -x scripts/*/*.sh; \
	else echo "shellcheck: not installed, skipped (brew install shellcheck)"; fi

# Pester 5 tests of the PowerShell helpers (tests/powershell), under pwsh.
pester:
	@if command -v pwsh >/dev/null 2>&1; then \
	  pwsh -NoProfile -Command 'if (-not (Get-Module -ListAvailable Pester | Where-Object { $$_.Version -ge [version]"5.0" })) { "pester: Pester 5 not installed, skipped (Install-Module Pester -Scope CurrentUser)"; exit 0 }; Import-Module Pester -MinimumVersion 5.0; $$r = Invoke-Pester -Path tests/powershell -PassThru -Output Normal; if ($$r.Result -ne "Passed") { exit 1 }'; \
	else echo "pester: pwsh not installed, skipped (brew install powershell)"; fi

tofu-fmt:
	@if command -v tofu >/dev/null 2>&1; then tofu -chdir=infra fmt -check -recursive; \
	else echo "tofu-fmt: tofu not installed, skipped (brew install opentofu)"; fi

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
