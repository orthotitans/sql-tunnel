# Specification package validation

Contract, schema, and OpenSpec CLI checks executed cleanly via `scripts/validate-contracts.ps1` (post-remediation `ADR-14`, `ADR-15` baseline `c95b271` on `fix/v2-remediation`):

- **Official OpenSpec CLI strict validation**: `@fission-ai/openspec@2.1.1 validate build-sql-tunnel-v2 --strict` passed (`Change 'build-sql-tunnel-v2' is valid`) across all 10 capability specs (85 requirements, 104 WHEN/THEN scenarios).
- **Generated TypeScript API client parity**: `node src/SqlTunnel.Web/scripts/generate-api-client.mjs --check` passed (`Generated API client is up to date.`).
- **JSON Schema Draft 2020-12 & OpenAPI 3.1.0 validation**: Verified 5 JSON artifacts (`contracts/client.schema.json`, `contracts/gateway.schema.json`, `contracts/openapi.json`, `config/client.example.json`, `config/gateway.example.json`), 17 unique OpenAPI `operationId`s (including optional `ImportPreview` `warnings`, `conflicts`, `addedProfileIds`, `updatedProfileIds`, `addedMappingIds`, and `updatedMappingIds`), 27 `ErrorCode` enum values, and all internal `$ref` targets.
- **`.NET` `ContractValidationTests`**: `dotnet test tests/SqlTunnel.Unit.Tests/SqlTunnel.Unit.Tests.csproj --filter "FullyQualifiedName~ContractValidationTests"` passed (`8/8` tests: embedded schema parity, example config Draft 2020-12 validation and round-trip serialization, unknown field rejection, OpenAPI operation/error-code parity, STG1 golden vectors, `FakePkiFixture`, and RFC 9457 `TunnelProblem` serialization).

External/environment gates remaining before production deployment (tracked in `docs/release-review.md` and `docs/network-feasibility.md`): production Authenticode release signing (`Verify-SqlTunnelRelease.ps1 -RequireSigned`), production network/PKI/AD authorization, elevated Windows VM SCM/reboot/stop-drain qualification, live SQL Server 2019/2022 + Kerberos SPN testing, and 72-hour staging endurance soak (`SQLTUNNEL_SOAK_HOURS=72`).
