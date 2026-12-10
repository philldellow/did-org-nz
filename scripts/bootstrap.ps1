param([switch]$TrustLocalCa,[switch]$SkipContainers)
$ErrorActionPreference='Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$tlsDir=Join-Path (Get-Location) '.secrets\local\tls'
$openssl=(Get-Command openssl -ErrorAction SilentlyContinue).Source
if(-not $openssl){$openssl='C:\Program Files\Git\usr\bin\openssl.exe'}
if(-not (Test-Path -LiteralPath $openssl)){throw 'Install OpenSSL from its vendor/distribution, or supply TLS key.pem, cert.pem and ca.pem under .secrets/local/tls.'}
New-Item -ItemType Directory -Force $tlsDir,'.state/local-verifier' | Out-Null
if(-not (Test-Path -LiteralPath "$tlsDir\cert.pem")){
 & $openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -noenc -keyout "$tlsDir\ca-key.pem" -out "$tlsDir\ca.pem" -days 30 -subj '/CN=did.org.nz local development CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
 if($LASTEXITCODE){throw 'CA generation failed'}
 & $openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -noenc -keyout "$tlsDir\key.pem" -out "$tlsDir\leaf.csr" -subj '/CN=localhost'
 Set-Content -LiteralPath "$tlsDir\leaf.ext" -Value "subjectAltName=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1`nbasicConstraints=critical,CA:FALSE`nkeyUsage=critical,digitalSignature`nextendedKeyUsage=serverAuth"
 & $openssl x509 -req -in "$tlsDir\leaf.csr" -CA "$tlsDir\ca.pem" -CAkey "$tlsDir\ca-key.pem" -CAcreateserial -out "$tlsDir\cert.pem" -days 14 -extfile "$tlsDir\leaf.ext"
 if($LASTEXITCODE){throw 'Server certificate generation failed'}
}
$identity=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls .secrets /inheritance:r /grant:r "${identity}:(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
if($LASTEXITCODE){throw 'Restricting secrets ACL failed'}
node scripts/operator.mjs init
if($LASTEXITCODE){throw 'Owner-controlled deployment initialization failed'}
if($TrustLocalCa){
 Write-Host 'Windows may ask you to approve this local development CA. Approve only the certificate just generated for this project. This is a classical local test CA, not public Web PKI.'
 Import-Certificate -FilePath "$tlsDir\ca.pem" -CertStoreLocation Cert:\CurrentUser\Root | Select-Object Subject,Thumbprint
}
if(-not $SkipContainers){docker compose up -d --build;if($LASTEXITCODE){throw 'Container startup failed'}}
Write-Host 'Local URLs: https://localhost:8780 (issuer), :8781 (wallet), :8782 (protected demo).'
Write-Host 'No owner account was created automatically. Bootstrap it using operator.mjs with your private password file; see README.md.'
