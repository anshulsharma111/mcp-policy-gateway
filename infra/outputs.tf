output "cloud_run_uri" {
  value       = google_cloud_run_v2_service.gateway.uri
  description = "Public Cloud Run URL."
}

output "artifact_registry_repository" {
  value = google_artifact_registry_repository.gateway.id
}

output "deploy_service_account" {
  value = google_service_account.deploy.email
}

output "budget_name" {
  value = try(google_billing_budget.monthly[0].name, null)
}
