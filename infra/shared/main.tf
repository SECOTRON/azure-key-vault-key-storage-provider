# One Premium vault with fixed HSM test keys for every VM test run. HSM keys are billed per key
# version and month (RSA-HSM 2048: ~1 USD, RSA-HSM 3072/4096 and EC-HSM: ~5 USD), even when a
# run deletes them after an hour, so runs must not create their own. Per-run roots (../) only
# grant the run's VM identity Key Vault Crypto User on these keys and remove it again.
#
# No management lock: a CanNotDelete lock on the group or vault would also block deleting the
# per-run role assignments below it. Instead: prevent_destroy here, purge protection on the
# vault, and the CI identity has no right to delete anything in this group.

locals {
  tags = { purpose = "akv-ksp-ci-keys" }
  keys = {
    ca-test-key         = { key_type = "RSA-HSM", key_size = 2048, curve = null }   # PremRsa
    ec-test-key         = { key_type = "EC-HSM", key_size = null, curve = "P-256" } # PremEc
    secotron-root-ca-r1 = { key_type = "RSA-HSM", key_size = 4096, curve = null }   # README / docs test
  }
}

data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "keys" {
  name     = var.resource_group
  location = var.location
  tags     = local.tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_key_vault" "keys" {
  name                       = var.vault_name
  location                   = azurerm_resource_group.keys.location
  resource_group_name        = azurerm_resource_group.keys.name
  tags                       = local.tags
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "premium"
  rbac_authorization_enabled = true
  purge_protection_enabled   = true
  soft_delete_retention_days = 90

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_role_assignment" "operator" {
  for_each = var.operator_principal_ids

  scope                = azurerm_key_vault.keys.id
  role_definition_name = "Key Vault Crypto Officer"
  principal_id         = each.value
}

resource "azurerm_key_vault_key" "test" {
  for_each = local.keys

  name         = each.key
  key_vault_id = azurerm_key_vault.keys.id
  key_type     = each.value.key_type
  key_size     = each.value.key_size
  curve        = each.value.curve
  key_opts     = ["sign", "verify"]

  depends_on = [azurerm_role_assignment.operator]

  lifecycle {
    prevent_destroy = true
  }
}

# ---- what the CI identity may do here: look up the vault and keys, and grant / remove
# Key Vault Crypto User for service principals (the run's VM identity), nothing else.

resource "azurerm_role_assignment" "ci_reader" {
  scope                = azurerm_key_vault.keys.id
  role_definition_name = "Reader"
  principal_id         = var.ci_principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "ci_key_reader" {
  scope                = azurerm_key_vault.keys.id
  role_definition_name = "Key Vault Reader"
  principal_id         = var.ci_principal_id
  principal_type       = "ServicePrincipal"
}

data "azurerm_role_definition" "crypto_user" {
  name = "Key Vault Crypto User"
}

locals {
  crypto_user_guid = basename(data.azurerm_role_definition.crypto_user.role_definition_id)
  ci_condition     = "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${local.crypto_user_guid}} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal')) AND ((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${local.crypto_user_guid}} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal'))"
}

resource "azurerm_role_assignment" "ci_grant_crypto_user" {
  scope                = azurerm_key_vault.keys.id
  role_definition_name = "Role Based Access Control Administrator"
  principal_id         = var.ci_principal_id
  principal_type       = "ServicePrincipal"
  condition_version    = "2.0"
  condition            = local.ci_condition
}
