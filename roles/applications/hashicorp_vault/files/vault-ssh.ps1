<#
.SYNOPSIS
  Get a 16-hour SSH certificate from Vault for logging in to the homelab
  as `automation` (Vault plan, phase 3).

.DESCRIPTION
  Signs in to Vault through Authentik (OIDC, since 2026-12-30): your browser
  opens auth.levantine.io, you confirm with your passkey, and the browser
  hands the result back to this script on http://localhost:8250. Only
  members of Authentik's `admins` group get in. Then it signs
  ~/.ssh/vault_ed25519.pub with ssh-client-signer/sign/admin and writes
  ~/.ssh/vault_ed25519-cert.pub. The Vault token is revoked at once.

  -BreakGlass: the old way, for when Authentik is down -- userpass `admin`
  with password + TOTP (both read from 1Password "Homelab Vault admin
  login" via the `op` CLI, or prompted for).

  It also keeps two things in place on this PC (idempotent):
   - ~/.ssh/known_hosts: an @cert-authority line for Vault's host CA, so
     host certificates are trusted and there are no host-key prompts.
   - ~/.ssh/config: a managed block -- user automation and the Vault key for
     the homelab, and ProxyJump through `service` for the 192.168.1.x VMs.

  Vault is reached through service's dashboard proxy
  (https://service.levantine.io/v1/), which works from the home LAN.
  If Vault is down: use the 1Password break-glass SSH key instead.

.EXAMPLE
  powershell -File vault-ssh.ps1
  ssh 192.168.1.41
.EXAMPLE
  powershell -File vault-ssh.ps1 -BreakGlass
#>
param(
  [string]$Vault = 'https://service.levantine.io',
  [string]$OpItem = 'Homelab Vault admin login',
  [string]$OpVault = 'Homelab',
  [switch]$BreakGlass
)
$ErrorActionPreference = 'Stop'
$sshDir = Join-Path $HOME '.ssh'
$key = Join-Path $sshDir 'vault_ed25519'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Get-TokenViaUserpass {
  # Break-glass: userpass + TOTP in one step.
  $env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
  $password = $null; $otp = $null
  if (Get-Command op -ErrorAction SilentlyContinue) {
    $password = op read "op://$OpVault/$OpItem/password"
    $otp = op item get $OpItem --vault $OpVault --otp
  }
  if (-not $password) {
    $sec = Read-Host 'Vault admin password' -AsSecureString
    $password = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
  }
  if (-not $otp) { $otp = Read-Host 'TOTP code' }
  $login = Invoke-RestMethod -Method Post -Uri "$Vault/v1/auth/userpass/login/admin" `
    -Headers @{ 'X-Vault-MFA' = "totp:$otp" } -ContentType 'application/json' `
    -Body (@{ password = $password } | ConvertTo-Json)
  return $login.auth.client_token
}

function Get-TokenViaOidc {
  # The same flow as `vault login -method=oidc`: Vault makes an Authentik
  # sign-in URL; the browser comes back to localhost:8250 with a code, which
  # Vault exchanges for a token.
  $redirect = 'http://localhost:8250/oidc/callback'
  $listener = New-Object System.Net.HttpListener
  $listener.Prefixes.Add('http://localhost:8250/')
  $listener.Start()
  try {
    $url = (Invoke-RestMethod -Method Post -Uri "$Vault/v1/auth/oidc/oidc/auth_url" -ContentType 'application/json' `
      -Body (@{ role = 'admin'; redirect_uri = $redirect } | ConvertTo-Json)).data.auth_url
    if (-not $url) { throw 'Vault returned no sign-in URL (is the oidc auth method set up?).' }
    Write-Host 'Opening your browser to sign in at auth.levantine.io ...'
    Start-Process $url
    $task = $listener.GetContextAsync()
    if (-not $task.Wait([TimeSpan]::FromMinutes(5))) { throw 'No sign-in within 5 minutes.' }
    $ctx = $task.Result
    $q = $ctx.Request.QueryString
    $msg = if ($q['code']) { 'Signed in. You can close this tab and go back to the terminal.' } else { "Sign-in failed: $($q['error_description'])$($q['error'])" }
    $bytes = [Text.Encoding]::UTF8.GetBytes("<html><body style='font-family:sans-serif;padding:2em'>$msg</body></html>")
    $ctx.Response.ContentType = 'text/html; charset=utf-8'
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.Close()
    if (-not $q['code']) { throw $msg }
    $cb = Invoke-RestMethod -Uri ("$Vault/v1/auth/oidc/oidc/callback?state=" + [uri]::EscapeDataString($q['state']) + '&code=' + [uri]::EscapeDataString($q['code']))
    return $cb.auth.client_token
  } finally {
    $listener.Stop()
  }
}

# --- login --------------------------------------------------------------------
$token = if ($BreakGlass) { Get-TokenViaUserpass } else { Get-TokenViaOidc }
if (-not $token) { throw 'Vault login returned no token.' }
$h = @{ 'X-Vault-Token' = $token }

try {
  # --- key pair (made once, never leaves this PC) -------------------------
  if (-not (Test-Path $key)) {
    ssh-keygen -q -t ed25519 -f $key -N '""' -C "vault-ssh@$env:COMPUTERNAME"
  }
  $pub = (Get-Content "$key.pub" -Raw).Trim()

  # --- sign ---------------------------------------------------------------
  $signed = Invoke-RestMethod -Method Post -Uri "$Vault/v1/ssh-client-signer/sign/admin" -Headers $h `
    -ContentType 'application/json' -Body (@{ public_key = $pub; valid_principals = 'automation'; cert_type = 'user' } | ConvertTo-Json)
  [IO.File]::WriteAllText("$key-cert.pub", $signed.data.signed_key.Trim() + "`n", $Utf8NoBom)
} finally {
  try { Invoke-RestMethod -Method Post -Uri "$Vault/v1/auth/token/revoke-self" -Headers $h | Out-Null } catch {}
}

# --- trust Vault's host CA ----------------------------------------------------
$hostCa = (Invoke-RestMethod -Uri "$Vault/v1/ssh-host-signer/public_key").Trim()
$caLine = "@cert-authority *.levantine.io,10.69.69.*,192.168.1.*,10.0.0.* $hostCa vault-host-ca"
$kh = Join-Path $sshDir 'known_hosts'
$lines = @(if (Test-Path $kh) { Get-Content $kh | Where-Object { $_ -notmatch 'vault-host-ca$' } })
[IO.File]::WriteAllText($kh, ((@($lines) + $caLine) -join "`n") + "`n", $Utf8NoBom)

# --- ssh config block ---------------------------------------------------------
$cfg = Join-Path $sshDir 'config'
$block = @"
# BEGIN vault-ssh (managed by ansible roles/applications/hashicorp_vault/files/vault-ssh.ps1)
Host service
  HostName 10.69.69.50
Host 192.168.1.*
  ProxyJump automation@10.69.69.50
Host service 10.69.69.* 192.168.1.* *.levantine.io
  User automation
  IdentityFile ~/.ssh/vault_ed25519
  CertificateFile ~/.ssh/vault_ed25519-cert.pub
# END vault-ssh
"@
$old = if (Test-Path $cfg) { Get-Content $cfg -Raw } else { '' }
$new = [regex]::Replace($old, '(?s)# BEGIN vault-ssh.*?# END vault-ssh\r?\n?', '')
$new = ($new.TrimEnd() + "`n`n" + $block.Replace("`r`n", "`n") + "`n").TrimStart()
if ($new -ne $old) { [IO.File]::WriteAllText($cfg, $new, $Utf8NoBom) }

$valid = (ssh-keygen -Lf "$key-cert.pub" | Select-String 'Valid:').ToString().Trim()
Write-Host "SSH certificate ready ($valid). Try: ssh service  /  ssh 192.168.1.41"
