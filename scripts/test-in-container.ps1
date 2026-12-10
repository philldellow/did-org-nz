# Runs node tests in a disposable, network-isolated container from the existing platform image.
# The repository is mounted read-only; the image supplies Node and locked production dependencies.
# Use when the host has no Node runtime on PATH. Does not touch running services or real state.
# Usage: scripts/test-in-container.ps1 tests/backup.test.mjs [more test files]
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Tests = @('tests/backup.test.mjs'))
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$image = if ($env:DID_TEST_IMAGE) { $env:DID_TEST_IMAGE } else { 'did-platform:0.6.10' }
$mounts = foreach ($name in 'src', 'scripts', 'tests', 'public', 'package.json') {
  '-v'; (Join-Path $root $name) + ':/app/' + $name + ':ro'
}
& docker run --rm --network none --memory 512m --cpus 2 --pids-limit 128 --read-only `
  --cap-drop ALL --security-opt no-new-privileges:true `
  --tmpfs /tmp:size=192m -e NODE_OPTIONS=--max-old-space-size=256 `
  @mounts $image node --test --test-concurrency=1 @Tests
exit $LASTEXITCODE
