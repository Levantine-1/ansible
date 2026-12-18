# thisper's Terraform also stores its DataGateway API key here
# (thisper/terraform/data_gateway_secret.tf).
path "kv/data/k8clusters/DataGatewayK8Cluster/thisperAPIKey" {
  capabilities = ["create", "read", "update"]
}
path "kv/metadata/k8clusters/DataGatewayK8Cluster/thisperAPIKey" {
  capabilities = ["read"]
}
