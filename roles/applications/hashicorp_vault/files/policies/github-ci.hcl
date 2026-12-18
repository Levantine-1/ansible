# GitHub Actions jobs of the Levantine-1 repos, logged in through the
# jwt-github/ auth method with GitHub's OIDC token (no stored Vault token).
# Terraform's DNS delegation record needs the zone-account key; the deploy
# job needs the Semaphore API token to trigger "Deploy Container".
path "aws-delegate/static-creds/terraform_admin" {
  capabilities = ["read"]
}
path "kv/data/semaphore/ci_api_token" {
  capabilities = ["read"]
}
