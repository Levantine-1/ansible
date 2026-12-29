# immich-s3-archive on the immich VM (roles/applications/immich): fetch its
# upload-only AWS key at each run. Nothing else.
path "aws/static-creds/immich_archive" {
  capabilities = ["read"]
}
