# Long-lived resources shared by all VM test runs: never destroyed by a run.
# Own root and own state (container tfstate-shared of the CI state account, which the CI
# identity cannot access; key shared/hsm-keys.tfstate). Applied by a
# maintainer with their own az login: `make shared-plan` / `make shared-apply`.
terraform {
  required_version = ">= 1.6"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
  }

  # storage_account_name comes from `tofu init -backend-config=...` (see the Makefile).
  backend "azurerm" {
    container_name   = "tfstate-shared"
    key              = "shared/hsm-keys.tfstate"
    use_azuread_auth = true
  }
}

provider "azurerm" {
  features {
    key_vault {
      # Never purge: purge protection is on, and these keys are meant to stay.
      purge_soft_delete_on_destroy = false
    }
  }
}
