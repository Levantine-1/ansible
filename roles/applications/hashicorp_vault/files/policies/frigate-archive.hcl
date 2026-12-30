# frigate-s3-archive on the frigate VM (roles/applications/frigate): fetch its
# upload-only AWS key at each run. Nothing else.
path "aws/static-creds/frigate_archive" {
  capabilities = ["read"]
}
