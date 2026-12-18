# Values for the per-run root (repository variables AZURE_KEYS_VAULT / AZURE_KEYS_RESOURCE_GROUP).
output "vault_name" {
  value = azurerm_key_vault.keys.name
}

output "resource_group" {
  value = azurerm_resource_group.keys.name
}

output "vault_uri" {
  value = azurerm_key_vault.keys.vault_uri
}

output "key_ids" {
  value = { for k, key in azurerm_key_vault_key.test : k => key.id }
}
