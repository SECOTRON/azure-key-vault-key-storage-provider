terraform {
  required_version = ">= 1.6"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.12"
    }
  }

  # Local state for now (gitignored; it contains the VM admin password).
  # For CI, switch to a remote backend (e.g. azurerm) and OIDC auth.
}

# Auth: Azure CLI locally; ARM_* env vars / OIDC in CI.
# Subscription comes from ARM_SUBSCRIPTION_ID (the Makefile sets it from `az`).
provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = var.purge_vaults
      recover_soft_deleted_key_vaults = false
    }
    # Shared-key access is disabled on the artifact account, so the provider must not poll its
    # data plane with account keys; everything here goes through the management plane.
    storage {
      data_plane_available = false
    }
    resource_group {
      prevent_deletion_if_contains_resources = false
    }
  }
}
