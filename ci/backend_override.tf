# Copied into infra/ by CI only (local development keeps local state). Values come from
# `tofu init -backend-config=...`; authentication is the workflow's OIDC identity.
terraform {
  backend "azurerm" {
    use_azuread_auth = true
    use_oidc         = true
  }
}
