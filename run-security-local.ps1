$ErrorActionPreference = "Stop"
$binDir = Resolve-Path (Join-Path $PSScriptRoot "..\bin") -ErrorAction SilentlyContinue
if ($binDir) { $env:Path = "$($binDir.Path);$($binDir.Path)\opengrep;$env:Path" }
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\reports" | Out-Null

Write-Host "Runtime: Node $(node -v) (ABI $(node -p 'process.versions.modules'))" -ForegroundColor Yellow

Write-Host "`n=== [1/6] Secret Detection (Gitleaks) ===" -ForegroundColor Cyan
gitleaks.exe git -v --redact .
if ($LASTEXITCODE -ne 0) { throw "Gitleaks failed" }

Write-Host "`n=== [2/6] SAST Gate 1 (ESLint 9 Security Flat Config) ===" -ForegroundColor Cyan
npx.cmd eslint server.js seed.js tests/
if ($LASTEXITCODE -ne 0) { throw "ESLint failed" }

Write-Host "`n=== [3/6] SAST Gate 2 (Opengrep ERROR Gate + SARIF Export) ===" -ForegroundColor Cyan
opengrep.exe scan --config rules/meridian-sast.yml --exclude node_modules --sarif --output reports/opengrep.sarif .
opengrep.exe scan --config rules/meridian-sast.yml --exclude node_modules --severity ERROR --error .
if ($LASTEXITCODE -ne 0) { throw "Opengrep failed" }

Write-Host "`n=== [4/6] SCA Dependency Gate (audit-ci high/critical runtime) ===" -ForegroundColor Cyan
npx.cmd audit-ci --config audit-ci.jsonc
if ($LASTEXITCODE -ne 0) { throw "audit-ci failed" }

Write-Host "`n=== [5/6] Supply-Chain Signatures & CycloneDX SBOM ===" -ForegroundColor Cyan
npm.cmd audit signatures
if ($LASTEXITCODE -ne 0) { throw "npm audit signatures failed" }
npm.cmd sbom --sbom-format=cyclonedx --omit=dev | Out-File -FilePath reports/sbom.cdx.json -Encoding utf8

Write-Host "`n=== [6/6] Custom Authorization & Business-Logic Tests ===" -ForegroundColor Cyan
node --test tests/security/access-policy.test.js tests/security/business-logic.test.js
if ($LASTEXITCODE -ne 0) { throw "Custom security tests failed" }

Write-Host "`nALL SIX SECURITY GATES PASSED." -ForegroundColor Green