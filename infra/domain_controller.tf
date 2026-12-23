# ---- Optional: Active Directory domain controller for the Enterprise CA test ----
# enable_domain_controller = true adds a second Windows Server VM to the same subnet with a
# static private IP. scripts/ci/enterprise-test.sh promotes it to the first DC of a new forest,
# points the CA VM's DNS at it, joins the CA VM, and builds an Enterprise root CA plus an
# Online Responder on two software keys in the run's Standard vault (no HSM key fees).
# Two more phases: a DNSSEC key signing key (KSK) that the provider creates on the domain
# controller's behalf in a dedicated per-run vault (config.json "create"), and the experimental
# AD FS token signing on the CA VM (one more software key).

variable "enable_domain_controller" {
  description = "Add a domain controller VM and the Enterprise CA / OCSP test keys (vm-tests-enterprise.yml)"
  type        = bool
  default     = false
}

variable "dc_vm_size" {
  description = "Size of the domain controller VM (must be allowed by the CI resource group's VM size policy)"
  type        = string
  default     = "Standard_D2s_v7"
}

variable "dc_image_sku" {
  description = "Windows Server image SKU of the domain controller"
  type        = string
  default     = "2022-datacenter-azure-edition"
}

variable "ad_domain_name" {
  description = "DNS name of the throwaway test forest"
  type        = string
  default     = "ad.akvksp.test"
}

locals {
  dc_count = var.enable_domain_controller ? 1 : 0
  # Fixed address inside the test subnet; Azure reserves .0-.3, the CA VM takes a dynamic one.
  dc_private_ip = cidrhost(azurerm_subnet.test.address_prefixes[0], 10)
  # Names follow the CA naming convention (docs/concepts/ca-naming.md): the key container is the CA name.
  enterprise_names = {
    ca     = "SECOTRON Test Enterprise CA R1"
    ocsp   = "SECOTRON Test OCSP Signer O1"
    adfs   = "SECOTRON Test ADFS Token Signing T1"
    dnssec = "SECOTRON Test DNSSEC KSK D1"
  }
}

resource "random_password" "dc_admin" {
  count            = local.dc_count
  length           = 24
  special          = true
  override_special = "!#%*-_"
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
}

# Software keys (Standard vault): the Enterprise CA key, the OCSP response signing key and the
# AD FS token signing key.
resource "azurerm_key_vault_key" "enterprise" {
  for_each = var.enable_domain_controller ? {
    ca   = "secotron-test-enterprise-ca-r1"
    ocsp = "secotron-test-ocsp-signer-o1"
    adfs = "secotron-test-adfs-token-signing-t1"
  } : {}

  name         = each.value
  key_vault_id = azurerm_key_vault.v["std"].id
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["sign", "verify"]

  depends_on = [time_sleep.rbac]
}

# Outbound only (run-command agent, Key Vault, storage); the NSG denies all inbound.
resource "azurerm_public_ip" "dc" {
  count               = local.dc_count
  name                = "pip-${var.name_prefix}-dc${local.sfx}"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_network_interface" "dc" {
  count               = local.dc_count
  name                = "nic-${var.name_prefix}-dc${local.sfx}"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.test.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.dc_private_ip
    public_ip_address_id          = azurerm_public_ip.dc[0].id
  }
}

resource "azurerm_network_interface_security_group_association" "dc" {
  count                     = local.dc_count
  network_interface_id      = azurerm_network_interface.dc[0].id
  network_security_group_id = azurerm_network_security_group.test.id
}

resource "azurerm_windows_virtual_machine" "dc" {
  count               = local.dc_count
  name                = "vm-${var.name_prefix}-dc${local.sfx}"
  computer_name       = "akvkspdc"
  location            = local.rg_location
  resource_group_name = local.rg_name
  tags                = local.tags
  size                = var.dc_vm_size
  admin_username      = "akvadmin"
  admin_password      = random_password.dc_admin[0].result
  # Spot like the test VM (main.tf).
  priority        = var.spot ? "Spot" : "Regular"
  eviction_policy = var.spot ? "Delete" : null
  max_bid_price   = var.spot ? -1 : null
  # Never patched or rebooted during a run; see the test VM in main.tf.
  patch_mode                                             = can(regex("azure-edition", var.dc_image_sku)) ? "AutomaticByPlatform" : "Manual"
  bypass_platform_safety_checks_on_user_schedule_enabled = can(regex("azure-edition", var.dc_image_sku))
  reboot_setting                                         = can(regex("azure-edition", var.dc_image_sku)) ? "Never" : null
  automatic_updates_enabled                              = can(regex("azure-edition", var.dc_image_sku))

  network_interface_ids = [azurerm_network_interface.dc[0].id]

  # Reads the test package and writes logs (and the run's PKI admin credential, see
  # scripts/windows/enterprise-test.ps1) in the run's artifact container.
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
    sku       = var.dc_image_sku
    version   = "latest"
  }
}

resource "azurerm_role_assignment" "dc_blobs" {
  count                = local.dc_count
  scope                = azurerm_storage_account.artifacts.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_windows_virtual_machine.dc[0].identity[0].principal_id
  principal_type       = "ServicePrincipal"
}

# The DNS server's key master creates its KSK through the provider ("create" in config.json),
# in a vault of its own that holds nothing else: create rights are vault-wide. Standard SKU
# (software keys: no per-key fee); destroyed with the run.
resource "azurerm_key_vault" "dnssec" {
  count                      = local.dc_count
  name                       = "${var.name_prefix}d${random_id.suffix.hex}"
  location                   = local.rg_location
  resource_group_name        = local.rg_name
  tags                       = local.tags
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  rbac_authorization_enabled = true
  purge_protection_enabled   = false # test vaults must be fully destroyable (production: on)
  soft_delete_retention_days = 7
}

# "AKV KSP CI Key Creator": the CI copy of samples/roles/key-creator.json (keys create, read,
# sign, verify, delete; no purge) plus encrypt/decrypt for the decryption test, created by
# scripts/azure/bootstrap-ci.sh, on this vault only.
resource "azurerm_role_assignment" "dc_dnssec_vault" {
  count                = local.dc_count
  scope                = azurerm_key_vault.dnssec[0].id
  role_definition_name = "AKV KSP CI Key Creator"
  principal_id         = azurerm_windows_virtual_machine.dc[0].identity[0].principal_id
  principal_type       = "ServicePrincipal"
}

# The refused-delete check (dc-dnssec): a software key in the run's Standard vault that the
# domain controller may use but not delete (Key Vault Crypto User at key scope: get, sign,
# verify, no keys/delete). The test records it as a created key and deletes it through CNG:
# the provider must report NTE_PERM and leave the key in place.
resource "azurerm_key_vault_key" "dc_no_delete" {
  count        = local.dc_count
  name         = "secotron-test-dc-no-delete"
  key_vault_id = azurerm_key_vault.v["std"].id
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["sign", "verify"]

  depends_on = [time_sleep.rbac]
}

resource "azurerm_role_assignment" "dc_no_delete" {
  count                = local.dc_count
  scope                = azurerm_key_vault_key.dc_no_delete[0].resource_versionless_id
  role_definition_name = "Key Vault Crypto User"
  principal_id         = azurerm_windows_virtual_machine.dc[0].identity[0].principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "dc" {
  count                 = local.dc_count
  virtual_machine_id    = azurerm_windows_virtual_machine.dc[0].id
  location              = local.rg_location
  enabled               = var.auto_shutdown
  daily_recurrence_time = var.shutdown_time
  timezone              = "UTC"

  notification_settings {
    enabled = false
  }
}

output "enterprise" {
  description = "Domain controller and key names for scripts/ci/enterprise-test.sh (null when disabled)"
  value = var.enable_domain_controller ? {
    dc_vm_name  = azurerm_windows_virtual_machine.dc[0].name
    dc_ip       = local.dc_private_ip
    domain_name = var.ad_domain_name
    keys = {
      (local.enterprise_names.ca)   = azurerm_key_vault_key.enterprise["ca"].id
      (local.enterprise_names.ocsp) = azurerm_key_vault_key.enterprise["ocsp"].id
      (local.enterprise_names.adfs) = azurerm_key_vault_key.enterprise["adfs"].id
    }
    # Not under keys: the DNS server creates its KSK, the provider creates it in this vault.
    dnssec_vault = azurerm_key_vault.dnssec[0].vault_uri
    # Versioned key id of the key the domain controller may use but not delete.
    no_delete_key = azurerm_key_vault_key.dc_no_delete[0].id
    ca_name       = local.enterprise_names.ca
    ocsp_name     = local.enterprise_names.ocsp
    adfs_name     = local.enterprise_names.adfs
    dnssec_name   = local.enterprise_names.dnssec
  } : null
}
