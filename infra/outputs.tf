output "resource_group" {
  value = local.rg_name
}

output "vm_name" {
  value = azurerm_windows_virtual_machine.test.name
}

output "vault_names" {
  description = "Comma-separated vault names for the integration script (Standard, Premium)"
  value       = join(",", [azurerm_key_vault.v["std"].name, azurerm_key_vault.v["prem"].name])
}

output "key_ids" {
  value = { for k, key in azurerm_key_vault_key.ca : k => key.id }
}

output "ec_key_ids" {
  value = { for k, key in azurerm_key_vault_key.ec : k => key.id }
}

# Name -> key URI map the on-VM tests use (written into the test package as keys.json).
output "test_keys" {
  value = {
    StdRsa  = azurerm_key_vault_key.ca["std"].id
    PremRsa = azurerm_key_vault_key.ca["prem"].id
    StdEc   = azurerm_key_vault_key.ec["std"].id
    PremEc  = azurerm_key_vault_key.ec["prem"].id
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
