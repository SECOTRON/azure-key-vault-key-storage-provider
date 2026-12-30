data "azurerm_client_config" "current" {}

resource "random_id" "suffix" {
  byte_length = 3
}

# Separate from the vault suffix so a replaced storage account gets a fresh name; reusing a
# just-deleted account name can leave Azure in a state where file-service reads 404.
resource "random_id" "storage" {
  byte_length = 3
}

resource "random_password" "vm_admin" {
  length           = 24
  special          = true
  override_special = "!#%*-_"
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
}

# Creation time, stamped on every resource so the cleanup workflow can find leftovers.
resource "time_static" "created" {}

locals {
  env = var.run_id == "" ? "dev" : var.run_id
  # Per-run suffix so parallel CI runs can share one resource group. Empty for local dev.
  sfx         = var.run_id == "" ? "" : "-${var.run_id}"
  rg_name     = var.existing_resource_group != "" ? data.azurerm_resource_group.existing[0].name : azurerm_resource_group.test[0].name
  rg_location = var.existing_resource_group != "" ? data.azurerm_resource_group.existing[0].location : azurerm_resource_group.test[0].location
  tags = merge({
    purpose = "akv-ksp-testing"
    env     = local.env
    run_id  = var.run_id == "" ? "dev" : var.run_id
    created = time_static.created.rfc3339
  }, var.ttl_hours > 0 ? { ttl_hours = tostring(var.ttl_hours) } : {}) # soak.tf
  # Vault names: 3-24 chars, alphanumeric + hyphen, globally unique.
  vault_names = {
    std  = "${var.name_prefix}s${random_id.suffix.hex}"
    prem = "${var.name_prefix}p${random_id.suffix.hex}"
  }
  all_vaults = {
    std  = { sku = "standard", key_type = "RSA" }
    prem = { sku = "premium", key_type = "RSA-HSM" }
  }
  # HSM keys are billed per key version and month, whether used for a minute or all month.
  # CI therefore reuses one persistent Premium vault with fixed HSM test keys
  # (existing_premium_vault) and only creates the Standard vault (software keys, no key fee).
  use_existing_prem = var.existing_premium_vault != null
  vaults            = { for k, v in local.all_vaults : k => v if !(k == "prem" && local.use_existing_prem) }

  vault_name_list = [for k in ["std", "prem"] : local.use_existing_prem && k == "prem" ? data.azurerm_key_vault.prem[0].name : azurerm_key_vault.v[k].name]
  ca_key_ids = merge(
    { for k, key in azurerm_key_vault_key.ca : k => key.id },
    local.use_existing_prem ? { prem = data.azurerm_key_vault_key.prem_rsa[0].id } : {},
  )
  ec_key_ids = merge(
    { for k, key in azurerm_key_vault_key.ec : k => key.id },
    local.use_existing_prem ? { prem = data.azurerm_key_vault_key.prem_ec[0].id } : {},
  )
  # ARM scopes of the existing HSM keys: the run's VM gets access to these keys only.
  existing_prem_key_scopes = local.use_existing_prem ? {
    rsa = "${data.azurerm_key_vault.prem[0].id}/keys/${var.existing_premium_vault.rsa_key}"
    ec  = "${data.azurerm_key_vault.prem[0].id}/keys/${var.existing_premium_vault.ec_key}"
  } : {}
  vm_name = "vm-${var.name_prefix}${local.sfx}"
}

resource "azurerm_resource_group" "test" {
  count    = var.existing_resource_group == "" ? 1 : 0
  name     = "rg-${var.name_prefix}-${local.env}"
  location = var.location
  tags     = local.tags
}

# CI runs in one pre-created resource group the CI identity is scoped to.
data "azurerm_resource_group" "existing" {
  count = var.existing_resource_group == "" ? 0 : 1
  name  = var.existing_resource_group
}

moved {
  from = azurerm_resource_group.test
  to   = azurerm_resource_group.test[0]
}

# ---- Key Vaults: Standard (software keys) and Premium (HSM-backed keys) ----

# CI: the persistent Premium vault and its HSM keys (created by scripts/azure/bootstrap-ci.sh).
data "azurerm_key_vault" "prem" {
  count               = local.use_existing_prem ? 1 : 0
  name                = var.existing_premium_vault.name
  resource_group_name = var.existing_premium_vault.resource_group
}

data "azurerm_key_vault_key" "prem_rsa" {
  count        = local.use_existing_prem ? 1 : 0
  name         = var.existing_premium_vault.rsa_key
  key_vault_id = data.azurerm_key_vault.prem[0].id
}

data "azurerm_key_vault_key" "prem_ec" {
  count        = local.use_existing_prem ? 1 : 0
  name         = var.existing_premium_vault.ec_key
  key_vault_id = data.azurerm_key_vault.prem[0].id
}

resource "azurerm_key_vault" "v" {
  for_each = local.vaults

  name                       = local.vault_names[each.key]
  location                   = local.rg_location
  resource_group_name        = local.rg_name
  tags                       = local.tags
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = each.value.sku
  rbac_authorization_enabled = true
  purge_protection_enabled   = false # test vaults must be fully destroyable
  soft_delete_retention_days = 7
}

# Whoever runs tofu manages keys (data plane).
resource "azurerm_role_assignment" "operator" {
  for_each = azurerm_key_vault.v

  scope                = each.value.id
  role_definition_name = "Key Vault Crypto Officer"
  principal_id         = data.azurerm_client_config.current.object_id
  principal_type       = var.operator_principal_type
}

# RBAC assignments take a while to propagate to the vault data plane.
resource "time_sleep" "rbac" {
  depends_on      = [azurerm_role_assignment.operator]
  create_duration = "60s"
}

resource "azurerm_key_vault_key" "ca" {
  for_each = local.vaults

  name         = "ca-test-key"
  key_vault_id = azurerm_key_vault.v[each.key].id
  key_type     = each.value.key_type
  key_size     = 2048
  key_opts     = ["sign", "verify"]

  depends_on = [time_sleep.rbac]
}

# EC P-256 test keys: software in the Standard vault, HSM-backed in the Premium vault.
resource "azurerm_key_vault_key" "ec" {
  for_each = local.vaults

  name         = "ec-test-key"
  key_vault_id = azurerm_key_vault.v[each.key].id
  key_type     = each.value.key_type == "RSA" ? "EC" : "EC-HSM"
  curve        = "P-256"
  key_opts     = ["sign", "verify"]

  depends_on = [time_sleep.rbac]
}

# RSA 3072 and EC P-384 CA keys (the sizes NSA and NIST guidance points to over RSA 2048 and
# P-256). Standard vault only: software keys have no monthly fee, HSM ones cost ~5 USD per
# key version and month; the provider path is the same.
resource "azurerm_key_vault_key" "ca_rsa3072" {
  for_each = { for k, v in local.vaults : k => v if k == "std" }

  name         = "ca-test-key-rsa3072"
  key_vault_id = azurerm_key_vault.v[each.key].id
  key_type     = "RSA"
  key_size     = 3072
  key_opts     = ["sign", "verify"]

  depends_on = [time_sleep.rbac]
}

resource "azurerm_key_vault_key" "ec_p384" {
  for_each = { for k, v in local.vaults : k => v if k == "std" }

  name         = "ec-test-key-p384"
  key_vault_id = azurerm_key_vault.v[each.key].id
  key_type     = "EC"
  curve        = "P-384"
  key_opts     = ["sign", "verify"]

  depends_on = [time_sleep.rbac]
}

# Second software keys for the new-key CA renewal test ("<CA name>(1)"). Standard vault only:
# software keys have no monthly fee, while every HSM key version costs one. The provider path
# is the same for HSM keys; only Key Vault differs.
resource "azurerm_key_vault_key" "ca_k1" {
  for_each = { for k, v in local.vaults : k => v if k == "std" }

  name         = "ca-test-key-k1"
  key_vault_id = azurerm_key_vault.v[each.key].id
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["sign", "verify"]

  depends_on = [time_sleep.rbac]
}

resource "azurerm_key_vault_key" "ec_k1" {
  for_each = { for k, v in local.vaults : k => v if k == "std" }

  name         = "ec-test-key-k1"
  key_vault_id = azurerm_key_vault.v[each.key].id
  key_type     = "EC"
  curve        = "P-256"
  key_opts     = ["sign", "verify"]

  depends_on = [time_sleep.rbac]
}

# ---- Artifact storage: ships the build to the VM and brings test logs back ----
# Keyless: shared-key access is off, everything authenticates with Entra ID / managed identity.

resource "azurerm_storage_account" "artifacts" {
  name                            = "${var.name_prefix}st${random_id.storage.hex}"
  location                        = local.rg_location
  resource_group_name             = local.rg_name
  tags                            = local.tags
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  shared_access_key_enabled       = false
  allow_nested_items_to_be_public = false
  default_to_oauth_authentication = true
}

resource "azurerm_storage_container" "artifacts" {
  name                  = "artifacts"
  storage_account_id    = azurerm_storage_account.artifacts.id
  container_access_type = "private"
}

resource "azurerm_role_assignment" "operator_blobs" {
  scope                = azurerm_storage_account.artifacts.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = data.azurerm_client_config.current.object_id
  principal_type       = var.operator_principal_type
}

# ---- Optional telemetry: Application Insights (workspace-based) ----
# The KSP itself only reports here if config.json carries the connection string; the VM test
# suite also posts one event per test step so a run can be followed with `make vm-watch`.

resource "azurerm_log_analytics_workspace" "test" {
  count = var.enable_app_insights ? 1 : 0

  name                = "log-${var.name_prefix}-${local.env}"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = 1 # hard cap so a runaway test cannot run up a bill
}

resource "azurerm_application_insights" "test" {
  count = var.enable_app_insights ? 1 : 0

  name                = "appi-${var.name_prefix}-${local.env}"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags
  workspace_id        = azurerm_log_analytics_workspace.test[0].id
  application_type    = "other"
}

# ---- Windows test VM (no inbound ports; tests run via `az vm run-command`) ----

resource "azurerm_virtual_network" "test" {
  name                = "vnet-${var.name_prefix}${local.sfx}"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags
  address_space       = ["10.20.0.0/24"]
}

resource "azurerm_subnet" "test" {
  name                 = "default"
  resource_group_name  = local.rg_name
  virtual_network_name = azurerm_virtual_network.test.name
  address_prefixes     = ["10.20.0.0/26"]
}

# Outbound-only: Key Vault and the run-command agent are reached over the internet.
resource "azurerm_public_ip" "test" {
  name                = "pip-${var.name_prefix}${local.sfx}"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags
  allocation_method   = "Static"
  sku                 = "Standard"
}

# Default NSG rules deny all inbound from the internet; no allow rules added.
resource "azurerm_network_security_group" "test" {
  name                = "nsg-${var.name_prefix}${local.sfx}"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags
}

resource "azurerm_network_interface" "test" {
  name                = "nic-${var.name_prefix}${local.sfx}"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.test.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.test.id
  }
}

resource "azurerm_network_interface_security_group_association" "test" {
  network_interface_id      = azurerm_network_interface.test.id
  network_security_group_id = azurerm_network_security_group.test.id
}

resource "azurerm_windows_virtual_machine" "test" {
  name                = local.vm_name
  computer_name       = "akvksp"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags
  size                = var.vm_size
  admin_username      = "akvadmin"
  admin_password      = random_password.vm_admin.result
  # Spot: ~80 % cheaper; Azure may refuse (capacity, Spot vCPU quota) or evict the VM. CI asks
  # for Spot on short runs only and falls back to a regular VM (scripts/ci/tofu-ci.sh).
  priority        = var.spot ? "Spot" : "Regular"
  eviction_policy = var.spot ? "Delete" : null
  max_bid_price   = var.spot ? -1 : null
  # Throwaway test VMs are never patched: an update reboot in the middle of a run breaks it
  # (it cut the 26 h soak of December 2026 at 15.5 h). Azure Edition images need platform
  # orchestrated patching; with the safety-check bypass and no maintenance schedule attached,
  # Azure installs nothing (platform mode requires Automatic Updates on). Other images:
  # manual mode with Windows Update off.
  patch_mode                                             = can(regex("azure-edition", var.vm_image_sku)) ? "AutomaticByPlatform" : "Manual"
  bypass_platform_safety_checks_on_user_schedule_enabled = can(regex("azure-edition", var.vm_image_sku))
  reboot_setting                                         = can(regex("azure-edition", var.vm_image_sku)) ? "Never" : null
  automatic_updates_enabled                              = can(regex("azure-edition", var.vm_image_sku))

  network_interface_ids = [azurerm_network_interface.test.id]

  # `configure --from azure-user-data` (scripts/windows/integration.ps1): the configuration
  # sits under secotron_akv_ksp beside another tool's settings, as docs/get-started/unattended.md shows.
  user_data = base64encode(jsonencode({
    other_tool       = { note = "ignored by the KSP" }
    secotron_akv_ksp = { keys = { "UserData Test" = local.ca_key_ids["std"] } }
  }))

  identity {
    type = "SystemAssigned"
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }

  source_image_reference {
    publisher = "MicrosoftWindowsServer"
    offer     = "WindowsServer"
    sku       = var.vm_image_sku
    version   = "latest"
  }
}

# VM identity may only sign with / read the test vaults it was given.
resource "azurerm_role_assignment" "vm_crypto_user" {
  for_each = azurerm_key_vault.v

  scope                = each.value.id
  role_definition_name = "Key Vault Crypto User"
  principal_id         = azurerm_windows_virtual_machine.test.identity[0].principal_id
  principal_type       = "ServicePrincipal"
}

# CI: the persistent HSM keys, at key scope (removed again by destroy).
resource "azurerm_role_assignment" "vm_crypto_user_existing" {
  for_each = local.existing_prem_key_scopes

  scope                = each.value
  role_definition_name = "Key Vault Crypto User"
  principal_id         = azurerm_windows_virtual_machine.test.identity[0].principal_id
  principal_type       = "ServicePrincipal"
}

# The VM reads the build and writes test logs.
resource "azurerm_role_assignment" "vm_blobs" {
  scope                = azurerm_storage_account.artifacts.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_windows_virtual_machine.test.identity[0].principal_id
  principal_type       = "ServicePrincipal"
}

# Key creation test (integration.ps1, one suite per image): a per-run Standard vault that holds
# nothing but the keys the provider creates for powershell.exe (config.json "create"; create
# rights are vault-wide). The VM identity gets "AKV KSP CI Key Creator" (the CI copy of
# samples/roles/key-creator.json plus encrypt/decrypt, created by scripts/azure/bootstrap-ci.sh
# and assignable only in the CI resource group), so this is on in CI only (tofu-ci.sh).
resource "azurerm_key_vault" "create" {
  count                      = var.enable_create_test ? 1 : 0
  name                       = "${var.name_prefix}c${random_id.suffix.hex}"
  location                   = local.rg_location
  resource_group_name        = local.rg_name
  tags                       = local.tags
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  rbac_authorization_enabled = true
  purge_protection_enabled   = false # test vaults must be fully destroyable
  soft_delete_retention_days = 7
}

resource "azurerm_role_assignment" "vm_key_creator" {
  count                = var.enable_create_test ? 1 : 0
  scope                = azurerm_key_vault.create[0].id
  role_definition_name = var.key_creator_role
  principal_id         = azurerm_windows_virtual_machine.test.identity[0].principal_id
  principal_type       = "ServicePrincipal"
}

# Safety net: shut down daily even if a test run forgets to deallocate.
resource "azurerm_dev_test_global_vm_shutdown_schedule" "test" {
  virtual_machine_id    = azurerm_windows_virtual_machine.test.id
  location              = local.rg_location
  enabled               = var.auto_shutdown
  daily_recurrence_time = var.shutdown_time
  timezone              = "UTC"

  notification_settings {
    enabled = false
  }
}
