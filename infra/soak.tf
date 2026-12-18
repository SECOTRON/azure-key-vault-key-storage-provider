# ---- Long-running (soak) test settings, see .github/workflows/vm-soak.yml ----
# A soak environment lives for more than a day: the daily auto-shutdown must be off, and the
# cleanup workflow must leave it alone until ttl_hours have passed (tag ttl_hours, read by
# scripts/ci/vm-cleanup.sh; without it the cleanup's default age of 4 hours applies).

variable "ttl_hours" {
  description = "Lifetime in hours the cleanup workflow grants this environment (tag ttl_hours). 0 = the cleanup default."
  type        = number
  default     = 0
  validation {
    condition     = var.ttl_hours >= 0 && var.ttl_hours <= 72 && floor(var.ttl_hours) == var.ttl_hours
    error_message = "ttl_hours must be a whole number from 0 to 72."
  }
}

variable "auto_shutdown" {
  description = "Daily auto-shutdown of the test VMs at shutdown_time (a safety net; off for soak runs)"
  type        = bool
  default     = true
}
