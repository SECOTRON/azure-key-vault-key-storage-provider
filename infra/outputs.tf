output "resource_group" {
  value = local.rg_name
}

output "vm_name" {
  value = azurerm_windows_virtual_machine.test.name
}

output "vault_names" {
  description = "Comma-separated vault names for the integration script (Standard, Premium)"
  value       = join(",", local.vault_name_list)
}

output "key_ids" {
  value = local.ca_key_ids
}

output "ec_key_ids" {
  value = local.ec_key_ids
}

# Name -> key URI map the on-VM tests use (written into the test package as keys.json).
output "test_keys" {
  value = {
    StdRsa  = local.ca_key_ids["std"]
    PremRsa = local.ca_key_ids["prem"]
    StdEc   = local.ec_key_ids["std"]
    PremEc  = local.ec_key_ids["prem"]
    # Standard vault only (software keys, no key fee).
    StdRsa3072 = azurerm_key_vault_key.ca_rsa3072["std"].id
    StdEcP384  = azurerm_key_vault_key.ec_p384["std"].id
  }
}

# CA key name -> URI of a second key, for the new-key renewal test (software keys only).
output "renewal_keys" {
  value = {
    StdRsa = azurerm_key_vault_key.ca_k1["std"].id
    StdEc  = azurerm_key_vault_key.ec_k1["std"].id
  }
}

output "storage_account" {
  value = azurerm_storage_account.artifacts.name
}

output "artifact_container" {
  value = azurerm_storage_container.artifacts.name
}

# Empty when App Insights is disabled. The connection string only allows writing telemetry.
output "app_insights_connection_string" {
  value     = one(azurerm_application_insights.test[*].connection_string)
  sensitive = true
}

output "app_insights_app_id" {
  value = one(azurerm_application_insights.test[*].app_id)
}

output "vm_admin_password" {
  value     = random_password.vm_admin.result
  sensitive = true
}

output "vm_image_sku" {
  value = var.vm_image_sku
}

output "create_vault" {
  description = "Vault URI where the test VM may create keys (empty without enable_create_test)"
  value       = var.enable_create_test ? azurerm_key_vault.create[0].vault_uri : ""
}
