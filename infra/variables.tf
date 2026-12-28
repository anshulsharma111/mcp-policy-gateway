variable "project_id" {
  type        = string
  description = "GCP project id."
}

variable "region" {
  type        = string
  description = "Cloud Run region."
  default     = "us-central1"
}

variable "service_name" {
  type        = string
  default     = "mcp-policy-gateway"
}

variable "image" {
  type        = string
  description = "Artifact Registry image URL."
  default     = ""
}

variable "billing_account" {
  type        = string
  description = "Billing account id for the $1 budget alert."
  default     = ""
}

variable "alert_email" {
  type        = string
  description = "Optional email for budget notifications."
  default     = ""
}
