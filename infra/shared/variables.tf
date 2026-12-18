variable "location" {
  description = "Azure region"
  type        = string
  default     = "westeurope"
}

variable "resource_group" {
  description = "Resource group of the persistent HSM test vault"
  type        = string
  default     = "rg-akvksp-ci-keys"
}

variable "vault_name" {
  description = "Globally unique name of the persistent Premium vault"
  type        = string
  default     = "akvkspcikeysc6e695"
}

variable "ci_principal_id" {
  description = "Object id of the CI service principal (secotron-akv-ksp-ci); see scripts/azure/bootstrap-ci.sh"
  type        = string
}

variable "operator_principal_ids" {
  description = "Users who may create and manage keys in the vault (Key Vault Crypto Officer)"
  type        = set(string)
  default     = []
}
