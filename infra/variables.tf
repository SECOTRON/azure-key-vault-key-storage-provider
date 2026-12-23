variable "location" {
  description = "Azure region"
  type        = string
  default     = "westeurope"
}

variable "name_prefix" {
  description = "Prefix for resource names"
  type        = string
  default     = "akvksp"
}

variable "vm_size" {
  description = "Windows VM size. Standard_B2ms is capacity-restricted for this subscription in westeurope."
  type        = string
  default     = "Standard_D2s_v7"
}

variable "shutdown_time" {
  description = "Daily VM auto-shutdown time (HHMM, UTC), a safety net for forgotten VMs"
  type        = string
  default     = "1900"
}

variable "run_id" {
  description = "Optional suffix so parallel CI runs get isolated environments. Empty = single shared dev environment."
  type        = string
  default     = ""
}

variable "enable_app_insights" {
  description = "Create a Log Analytics workspace + Application Insights for test telemetry (optional)"
  type        = bool
  default     = true
}

variable "existing_resource_group" {
  description = "Deploy into this existing resource group instead of creating one (CI uses a dedicated, pre-created group)"
  type        = string
  default     = ""
}

variable "vm_image_sku" {
  description = "Windows Server image SKU (publisher MicrosoftWindowsServer, offer WindowsServer). Gen2 images only, the default VM size requires them."
  type        = string
  default     = "2022-datacenter-azure-edition"
}

variable "purge_vaults" {
  description = "Purge soft-deleted vaults on destroy. CI leaves them to expire, so its identity needs no subscription-wide purge right."
  type        = bool
  default     = true
}

variable "existing_premium_vault" {
  description = <<-EOT
    Use this existing Premium vault and its HSM keys instead of creating a Premium vault per
    environment (CI: HSM keys cost a monthly fee per key version, even when deleted after a
    run). null = create one (local development). The keys must exist: RSA-HSM 2048 and
    EC-HSM P-256 with sign/verify.
  EOT
  type = object({
    name           = string
    resource_group = string
    rsa_key        = optional(string, "ca-test-key")
    ec_key         = optional(string, "ec-test-key")
  })
  default = null
}

variable "operator_principal_type" {
  description = "Principal type of whoever runs tofu (gets data-plane roles on the test vaults and storage): User locally, ServicePrincipal in CI. Azure needs it explicitly for role assignments restricted by an ABAC PrincipalType condition."
  type        = string
  default     = "User"
  validation {
    condition     = contains(["User", "ServicePrincipal", "Group"], var.operator_principal_type)
    error_message = "operator_principal_type must be User, ServicePrincipal or Group."
  }
}

variable "spot" {
  description = "Spot VMs (pay at most the regular price, may be refused or evicted); for short CI runs, never the soak"
  type        = bool
  default     = false
}

variable "enable_create_test" {
  description = "Add a dedicated vault where the test VM may create keys (key creation step of integration.ps1); needs key_creator_role assignable in the resource group"
  type        = bool
  default     = false
}

variable "key_creator_role" {
  description = "Role the test VM gets on the key creation vault (keys create/read/sign/verify/delete plus encrypt/decrypt)"
  type        = string
  default     = "AKV KSP CI Key Creator"
}
