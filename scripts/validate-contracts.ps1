#Requires -Version 7.0
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '..')
Push-Location $RepoRoot
try {
    Write-Host '=== 1. Validating OpenSpec (strict) ==='
    & npx --yes @fission-ai/openspec@latest validate build-sql-tunnel-v2 --strict
    if ($LASTEXITCODE -ne 0) {
        throw "OpenSpec strict validation failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== 2. Checking generated TypeScript API client ==='
    & node (Join-Path $RepoRoot 'src\SqlTunnel.Web\scripts\generate-api-client.mjs') --check
    if ($LASTEXITCODE -ne 0) {
        throw "Generated TypeScript API client check failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== 3. Checking JSON schemas, examples, and OpenAPI structure ==='
    $JsonCheckScript = @'
const fs = require('fs');
const path = require('path');

const files = [
  'contracts/client.schema.json',
  'contracts/gateway.schema.json',
  'contracts/openapi.json',
  'config/client.example.json',
  'config/gateway.example.json',
];

const parsed = {};
for (const f of files) {
  parsed[f] = JSON.parse(fs.readFileSync(f, 'utf8'));
}

const openapi = parsed['contracts/openapi.json'];
if (openapi.openapi !== '3.1.0') {
  throw new Error(`Expected OpenAPI 3.1.0, got ${openapi.openapi}`);
}

const schemas = openapi.components?.schemas ?? {};
function verifyRefs(node, fileLabel) {
  if (Array.isArray(node)) {
    for (const item of node) verifyRefs(item, fileLabel);
  } else if (node && typeof node === 'object') {
    if (typeof node.$ref === 'string') {
      if (node.$ref.startsWith('#/components/schemas/')) {
        const target = node.$ref.slice('#/components/schemas/'.length);
        if (!Object.prototype.hasOwnProperty.call(schemas, target)) {
          throw new Error(`Unresolved OpenAPI $ref ${node.$ref}`);
        }
      } else if (node.$ref.startsWith('#/$defs/')) {
        const target = node.$ref.slice('#/$defs/'.length);
        if (!Object.prototype.hasOwnProperty.call(parsed[fileLabel].$defs ?? {}, target)) {
          throw new Error(`Unresolved schema $ref ${node.$ref} in ${fileLabel}`);
        }
      }
    }
    for (const v of Object.values(node)) verifyRefs(v, fileLabel);
  }
}

verifyRefs(openapi, 'contracts/openapi.json');
verifyRefs(parsed['contracts/client.schema.json'], 'contracts/client.schema.json');
verifyRefs(parsed['contracts/gateway.schema.json'], 'contracts/gateway.schema.json');

const opIds = new Set();
for (const pathObj of Object.values(openapi.paths ?? {})) {
  for (const op of Object.values(pathObj)) {
    if (op && typeof op === 'object' && op.operationId) {
      if (opIds.has(op.operationId)) {
        throw new Error(`Duplicate operationId: ${op.operationId}`);
      }
      opIds.add(op.operationId);
    }
  }
}

if (opIds.size !== 17) {
  throw new Error(`Expected 17 OpenAPI operations, got ${opIds.size}`);
}

const errorCodes = schemas.ErrorCode?.enum ?? [];
if (errorCodes.length !== 27) {
  throw new Error(`Expected 27 ErrorCode enum values, got ${errorCodes.length}`);
}

console.log(`Validated ${files.length} JSON artifacts, ${opIds.size} operations, and ${errorCodes.length} error codes.`);
'@
    $JsonCheckScript | & node -
    if ($LASTEXITCODE -ne 0) {
        throw "JSON/OpenAPI validation script failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== 4. Running .NET ContractValidationTests ==='
    & dotnet test (Join-Path $RepoRoot 'tests\SqlTunnel.Unit.Tests\SqlTunnel.Unit.Tests.csproj') --filter 'FullyQualifiedName~ContractValidationTests' --verbosity minimal
    if ($LASTEXITCODE -ne 0) {
        throw "ContractValidationTests failed with exit code $LASTEXITCODE"
    }

    Write-Host 'All contract validations passed.'
}
finally {
    Pop-Location
}
