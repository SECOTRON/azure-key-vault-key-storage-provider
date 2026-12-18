# shellcheck shell=bash
# Source this file: exports TF_ENCRYPTION so that OpenTofu encrypts CI state and plans
# (AES-GCM, key derived with PBKDF2 from TF_STATE_PASSPHRASE, an environment secret).
# The configuration comes through the environment, so infra/ itself stays usable locally
# without a passphrase (local development keeps plain local state).
# enforced = true: OpenTofu refuses to read or write unencrypted state or plans.
: "${TF_STATE_PASSPHRASE:?TF_STATE_PASSPHRASE (environment secret) is required: CI state is always encrypted}"
if [ "${#TF_STATE_PASSPHRASE}" -lt 32 ] || [[ ! "$TF_STATE_PASSPHRASE" =~ ^[A-Za-z0-9]+$ ]]; then
  echo "TF_STATE_PASSPHRASE must be at least 32 alphanumeric characters" >&2
  return 2
fi
TF_ENCRYPTION=$(cat <<HCL
key_provider "pbkdf2" "ci" {
  passphrase = "${TF_STATE_PASSPHRASE}"
}
method "aes_gcm" "ci" {
  keys = key_provider.pbkdf2.ci
}
state {
  method   = method.aes_gcm.ci
  enforced = true
}
plan {
  method   = method.aes_gcm.ci
  enforced = true
}
HCL
)
export TF_ENCRYPTION
