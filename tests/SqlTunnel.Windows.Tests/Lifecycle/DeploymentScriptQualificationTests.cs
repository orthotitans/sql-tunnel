namespace SqlTunnel.Windows.Tests.Lifecycle;

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

/// <summary>
/// Qualifies PowerShell deployment, verification, upgrade, and rollback scripts (QA-05, WIN-02, WIN-07).
/// </summary>
public sealed class DeploymentScriptQualificationTests : IDisposable
{
    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };

    private readonly string _tempRoot;
    private readonly string _repoRoot;

    public DeploymentScriptQualificationTests()
    {
        _tempRoot = LifecycleTestFixture.CreateTempDirectory("DeploymentScripts");
        _repoRoot = LifecycleTestFixture.FindRepoRoot();
    }

    public void Dispose()
    {
        LifecycleTestFixture.TryDeleteDirectory(_tempRoot);
    }

    [Fact]
    public async Task AllPowerShellScripts_ParseWithZeroAstSyntaxErrors()
    {
        string scriptsDir = Path.Combine(_repoRoot, "scripts");
        string[] ps1Files = Directory.GetFiles(scriptsDir, "*.ps1", SearchOption.AllDirectories);
        Assert.True(ps1Files.Length >= 7, $"Expected at least 7 .ps1 files under scripts/, found {ps1Files.Length}.");

        string command = @"
$ErrorActionPreference = 'Stop'
$files = Get-ChildItem -LiteralPath 'scripts' -Filter '*.ps1' -Recurse -File
$errors = @()
foreach ($f in $files) {
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        $errors += ""$($f.FullName): $($parseErrors.Count) parse error(s)""
    }
}
if ($errors.Count -gt 0) {
    throw ($errors -join '; ')
}
Write-Output ""PARSED=$($files.Count)""
";
        ProcessExecutionResult result = await LifecycleTestFixture.RunPwshCommandAsync(command, _repoRoot);
        Assert.True(result.ExitCode == 0, $"AST parse failed: {result.CombinedOutput}");
        Assert.Contains($"PARSED={ps1Files.Length}", result.StandardOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InstallAndUninstallWhatIf_ProduceBoundedPlansWithoutWildcardOrPort3389Rules()
    {
        string installScript = Path.Combine(_repoRoot, "scripts", "install", "Install-SqlTunnel.ps1");
        string uninstallScript = Path.Combine(_repoRoot, "scripts", "uninstall", "Uninstall-SqlTunnel.ps1");
        string gatewayConfig = Path.Combine(_repoRoot, "config", "gateway.example.json");
        string clientConfig = Path.Combine(_repoRoot, "config", "client.example.json");

        // 1. Gateway install -WhatIf with opt-in explicit firewall rule
        ProcessExecutionResult gwInstall = await LifecycleTestFixture.RunPwshFileAsync(
            installScript,
            ["-Role", "Gateway", "-ConfigPath", gatewayConfig, "-ConfigureFirewall", "-SkipCertCheck", "-WhatIf"],
            _repoRoot);

        Assert.True(gwInstall.ExitCode == 0, gwInstall.CombinedOutput);
        Assert.Contains("SqlTunnelGateway", gwInstall.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("EventLogSource    : SqlTunnelGateway", gwInstall.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("What if: Performing the operation \"Register Windows Event Log source in 'Application' log\" on target \"SqlTunnelGateway\"", gwInstall.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("10.20.0.10:7443 from 10.30.0.0/24", gwInstall.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain("3389", gwInstall.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain("0.0.0.0", gwInstall.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain("::/0", gwInstall.StandardOutput, StringComparison.Ordinal);

        // 2. Client install -WhatIf
        ProcessExecutionResult cliInstall = await LifecycleTestFixture.RunPwshFileAsync(
            installScript,
            ["-Role", "Client", "-ConfigPath", clientConfig, "-SkipCertCheck", "-WhatIf"],
            _repoRoot);

        Assert.True(cliInstall.ExitCode == 0, cliInstall.CombinedOutput);
        Assert.Contains("SqlTunnelClient", cliInstall.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("EventLogSource    : SqlTunnelClient", cliInstall.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("What if: Performing the operation \"Register Windows Event Log source in 'Application' log\" on target \"SqlTunnelClient\"", cliInstall.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain("3389", cliInstall.StandardOutput, StringComparison.Ordinal);

        // 3. Reject wildcard firewall CIDR and port 3389 even in -WhatIf
        ProcessExecutionResult wildcardReject = await LifecycleTestFixture.RunPwshFileAsync(
            installScript,
            ["-Role", "Gateway", "-ConfigPath", gatewayConfig, "-ConfigureFirewall", "-AllowedSourceCidrs", "0.0.0.0/0", "-SkipCertCheck", "-WhatIf"],
            _repoRoot);

        Assert.NotEqual(0, wildcardReject.ExitCode);
        Assert.Contains("Wildcard/unrestricted CIDR", wildcardReject.CombinedOutput, StringComparison.OrdinalIgnoreCase);

        ProcessExecutionResult port3389Reject = await LifecycleTestFixture.RunPwshFileAsync(
            installScript,
            ["-Role", "Gateway", "-ConfigPath", gatewayConfig, "-ConfigureFirewall", "-GatewayListenPort", "3389", "-SkipCertCheck", "-WhatIf"],
            _repoRoot);

        Assert.NotEqual(0, port3389Reject.ExitCode);
        Assert.Contains("3389", port3389Reject.CombinedOutput, StringComparison.Ordinal);

        // 4. Uninstall -WhatIf preserves DataRoot by default and scopes firewall rule prefix
        ProcessExecutionResult gwUninstall = await LifecycleTestFixture.RunPwshFileAsync(
            uninstallScript,
            ["-Role", "Gateway", "-WhatIf"],
            _repoRoot);

        Assert.True(gwUninstall.ExitCode == 0, gwUninstall.CombinedOutput);
        Assert.Contains("PRESERVED", gwUninstall.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("SqlTunnel-Gateway-default-*", gwUninstall.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("NEVER removed automatically", gwUninstall.StandardOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UpgradeAndRollbackLabSimulation_EnforcesChecksumsSignatureGateAndSnapshotIntegrity()
    {
        string upgradeScript = Path.Combine(_repoRoot, "scripts", "upgrade", "Upgrade-SqlTunnel.ps1");
        string rollbackScript = Path.Combine(_repoRoot, "scripts", "rollback", "Rollback-SqlTunnel.ps1");

        string labRoot = Path.Combine(_tempRoot, "lab-upgrade-1.0.0-to-1.1.0");
        string installRoot = Path.Combine(labRoot, "install");
        string dataRoot = Path.Combine(labRoot, "data");
        string release110Dir = Path.Combine(labRoot, "release-1.1.0");
        string rollbackSnapshotDir = Path.Combine(dataRoot, "rollback", "20261124T120000Z-1.0.0-to-1.1.0");

        // Seed active 1.0.0 installation & rollback snapshot
        SeedActiveInstallation(installRoot, dataRoot, version: "1.0.0");
        SeedRollbackSnapshot(installRoot, dataRoot, rollbackSnapshotDir, previousVersion: "1.0.0", targetVersion: "1.1.0");

        // Seed staged 1.1.0 unsigned-lab release bundle
        SeedStagedReleaseBundle(release110Dir, version: "1.1.0", _repoRoot, includeWebAndAllRoles: false);

        string activeExePath = Path.Combine(installRoot, "Gateway", "SqlTunnel.Gateway.exe");
        string activeManifestPath = Path.Combine(dataRoot, "install-manifest.json");
        byte[] activeExeBefore = await File.ReadAllBytesAsync(activeExePath);
        byte[] activeManifestBefore = await File.ReadAllBytesAsync(activeManifestPath);

        // 1. Valid SHA-256 + -AllowUnsignedLab + -DryRun succeeds
        ProcessExecutionResult validUpgradeDryRun = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            [
                "-Role", "Gateway",
                "-ReleaseDir", release110Dir,
                "-InstallRoot", Path.Combine(installRoot, "Gateway"),
                "-DataRoot", dataRoot,
                "-AllowUnsignedLab",
                "-DryRun"
            ],
            _repoRoot);

        Assert.True(validUpgradeDryRun.ExitCode == 0, validUpgradeDryRun.CombinedOutput);
        Assert.Contains("TargetVersion  : 1.1.0 (signing: unsigned-lab)", validUpgradeDryRun.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("Verification and plan checks succeeded", validUpgradeDryRun.StandardOutput, StringComparison.Ordinal);

        // 2. Unsigned bundle WITHOUT -AllowUnsignedLab is REJECTED fail-closed and active files remain untouched
        ProcessExecutionResult unsignedRejected = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            [
                "-Role", "Gateway",
                "-ReleaseDir", release110Dir,
                "-InstallRoot", Path.Combine(installRoot, "Gateway"),
                "-DataRoot", dataRoot,
                "-DryRun"
            ],
            _repoRoot);

        Assert.NotEqual(0, unsignedRejected.ExitCode);
        Assert.Contains("signature check failed", unsignedRejected.CombinedOutput, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(activeExeBefore, await File.ReadAllBytesAsync(activeExePath));
        Assert.Equal(activeManifestBefore, await File.ReadAllBytesAsync(activeManifestPath));

        // 3. Corrupted SHA-256 hash in staged bundle is REJECTED before touching active files (even with -AllowUnsignedLab)
        string stagedDllPath = Path.Combine(release110Dir, "Gateway", "SqlTunnel.Gateway.dll");
        byte[] originalDllBytes = await File.ReadAllBytesAsync(stagedDllPath);
        await File.WriteAllBytesAsync(stagedDllPath, Encoding.UTF8.GetBytes("TAMPERED-BINARY-PAYLOAD-1.1.0"));

        ProcessExecutionResult corruptHashRejected = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            [
                "-Role", "Gateway",
                "-ReleaseDir", release110Dir,
                "-InstallRoot", Path.Combine(installRoot, "Gateway"),
                "-DataRoot", dataRoot,
                "-AllowUnsignedLab",
                "-DryRun"
            ],
            _repoRoot);

        Assert.NotEqual(0, corruptHashRejected.ExitCode);
        Assert.Contains("SHA-256 mismatch", corruptHashRejected.CombinedOutput, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(activeExeBefore, await File.ReadAllBytesAsync(activeExePath));
        Assert.Equal(activeManifestBefore, await File.ReadAllBytesAsync(activeManifestPath));

        // Restore staged DLL for clean state
        await File.WriteAllBytesAsync(stagedDllPath, originalDllBytes);

        // 4. Rollback validation (-DryRun) verifies 1.0.0 snapshot hashes and fails if backup snapshot is tampered
        ProcessExecutionResult validRollbackDryRun = await LifecycleTestFixture.RunPwshFileAsync(
            rollbackScript,
            [
                "-Role", "Gateway",
                "-RollbackDir", rollbackSnapshotDir,
                "-InstallRoot", Path.Combine(installRoot, "Gateway"),
                "-DataRoot", dataRoot,
                "-DryRun"
            ],
            _repoRoot);

        Assert.True(validRollbackDryRun.ExitCode == 0, validRollbackDryRun.CombinedOutput);
        Assert.Contains("RestoreVersion  : 1.0.0 (from 1.1.0)", validRollbackDryRun.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("Rollback snapshot integrity verified", validRollbackDryRun.StandardOutput, StringComparison.Ordinal);

        string backupConfigPath = Path.Combine(rollbackSnapshotDir, "config", "settings.json");
        byte[] backupConfigBefore = await File.ReadAllBytesAsync(backupConfigPath);
        await File.WriteAllBytesAsync(backupConfigPath, Encoding.UTF8.GetBytes("{\"tampered\":true}"));

        ProcessExecutionResult corruptRollbackRejected = await LifecycleTestFixture.RunPwshFileAsync(
            rollbackScript,
            [
                "-Role", "Gateway",
                "-RollbackDir", rollbackSnapshotDir,
                "-InstallRoot", Path.Combine(installRoot, "Gateway"),
                "-DataRoot", dataRoot,
                "-DryRun"
            ],
            _repoRoot);

        Assert.NotEqual(0, corruptRollbackRejected.ExitCode);
        Assert.Contains("SHA-256 mismatch", corruptRollbackRejected.CombinedOutput, StringComparison.OrdinalIgnoreCase);

        await File.WriteAllBytesAsync(backupConfigPath, backupConfigBefore);
    }

    [Fact]
    public async Task UpgradeAndRollbackLiveConfig_SucceedWithoutSettingsJsonAndVerifyAllLiveConfigHashes()
    {
        string upgradeScript = Path.Combine(_repoRoot, "scripts", "upgrade", "Upgrade-SqlTunnel.ps1");
        string rollbackScript = Path.Combine(_repoRoot, "scripts", "rollback", "Rollback-SqlTunnel.ps1");

        string labRoot = Path.Combine(_tempRoot, "lab-live-config-no-settings");
        string installRoot = Path.Combine(labRoot, "install");
        string dataRoot = Path.Combine(labRoot, "data");
        string release110Dir = Path.Combine(labRoot, "release-1.1.0");
        string rollbackSnapshotDir = Path.Combine(dataRoot, "rollback", "20261124T130000Z-1.0.0-to-1.1.0");

        // Seed Client installation with live config.json, config.lkg.json, and intent-journal.json ONLY (no settings.json)
        SeedActiveLiveInstallationWithoutSettings(installRoot, dataRoot, version: "1.0.0");
        SeedLiveRollbackSnapshotWithoutSettings(installRoot, dataRoot, rollbackSnapshotDir, previousVersion: "1.0.0", targetVersion: "1.1.0");
        SeedStagedReleaseBundle(release110Dir, version: "1.1.0", _repoRoot, includeWebAndAllRoles: true);

        Assert.False(File.Exists(Path.Combine(dataRoot, "settings.json")));

        // 1. Upgrade -DryRun succeeds without settings.json and resolves live config.json
        ProcessExecutionResult upgradeDryRun = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            [
                "-Role", "Client",
                "-ReleaseDir", release110Dir,
                "-InstallRoot", Path.Combine(installRoot, "Client"),
                "-DataRoot", dataRoot,
                "-AllowUnsignedLab",
                "-DryRun"
            ],
            _repoRoot);

        Assert.True(upgradeDryRun.ExitCode == 0, upgradeDryRun.CombinedOutput);
        Assert.Contains(Path.Combine(dataRoot, "config.json"), upgradeDryRun.StandardOutput, StringComparison.Ordinal);

        // 2. Rollback -DryRun verifies config.json, config.lkg.json, and intent-journal.json without settings.json
        ProcessExecutionResult rollbackDryRun = await LifecycleTestFixture.RunPwshFileAsync(
            rollbackScript,
            [
                "-Role", "Client",
                "-RollbackDir", rollbackSnapshotDir,
                "-InstallRoot", Path.Combine(installRoot, "Client"),
                "-DataRoot", dataRoot,
                "-DryRun"
            ],
            _repoRoot);

        Assert.True(rollbackDryRun.ExitCode == 0, rollbackDryRun.CombinedOutput);
        Assert.Contains("Rollback snapshot integrity verified", rollbackDryRun.StandardOutput, StringComparison.Ordinal);

        // 3. Tampering with any of config.json, config.lkg.json, or intent-journal.json is rejected
        foreach (string liveFile in new[] { "config.json", "config.lkg.json", "intent-journal.json" })
        {
            string backupFile = Path.Combine(rollbackSnapshotDir, "config", liveFile);
            byte[] original = await File.ReadAllBytesAsync(backupFile);
            try
            {
                await File.WriteAllBytesAsync(backupFile, Encoding.UTF8.GetBytes("{\"tampered\":true}"));
                ProcessExecutionResult tamperedRollback = await LifecycleTestFixture.RunPwshFileAsync(
                    rollbackScript,
                    [
                        "-Role", "Client",
                        "-RollbackDir", rollbackSnapshotDir,
                        "-InstallRoot", Path.Combine(installRoot, "Client"),
                        "-DataRoot", dataRoot,
                        "-DryRun"
                    ],
                    _repoRoot);

                Assert.NotEqual(0, tamperedRollback.ExitCode);
                Assert.Contains("SHA-256 mismatch", tamperedRollback.CombinedOutput, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                await File.WriteAllBytesAsync(backupFile, original);
            }
        }

        // 4. Verify non-elevated invocations return exact documented exit code 3 (without Write-Error masking)
        if (!LifecycleTestFixture.IsCurrentProcessElevated())
        {
            ProcessExecutionResult nonElevUpgrade = await LifecycleTestFixture.RunPwshFileAsync(
                upgradeScript,
                [
                    "-Role", "Client",
                    "-ReleaseDir", release110Dir,
                    "-InstallRoot", Path.Combine(installRoot, "Client"),
                    "-DataRoot", dataRoot,
                    "-AllowUnsignedLab"
                ],
                _repoRoot);
            Assert.Equal(3, nonElevUpgrade.ExitCode);

            ProcessExecutionResult nonElevRollback = await LifecycleTestFixture.RunPwshFileAsync(
                rollbackScript,
                [
                    "-Role", "Client",
                    "-RollbackDir", rollbackSnapshotDir,
                    "-InstallRoot", Path.Combine(installRoot, "Client"),
                    "-DataRoot", dataRoot
                ],
                _repoRoot);
            Assert.Equal(3, nonElevRollback.ExitCode);
        }
    }

    [Fact]
    public async Task VerifySqlTunnelRelease_ValidatesBundleLayoutSbomChecksumsAndRequireSignedGate()
    {
        string verifyScript = Path.Combine(_repoRoot, "scripts", "verify", "Verify-SqlTunnelRelease.ps1");
        string releaseDir = Path.Combine(_tempRoot, "release-verify-2.0.0");
        string reportPath = Path.Combine(_tempRoot, "verify-report.json");

        SeedStagedReleaseBundle(releaseDir, version: "2.0.0", _repoRoot, includeWebAndAllRoles: true);

        // 1. Lab verification passes (unsigned-lab reported transparently)
        ProcessExecutionResult labVerify = await LifecycleTestFixture.RunPwshFileAsync(
            verifyScript,
            ["-ReleaseDir", releaseDir, "-SkipSmokeTests", "-ReportOutPath", reportPath],
            _repoRoot);

        Assert.True(labVerify.ExitCode == 0, labVerify.CombinedOutput);
        Assert.True(File.Exists(reportPath));

        using (JsonDocument reportDoc = JsonDocument.Parse(await File.ReadAllTextAsync(reportPath)))
        {
            Assert.True(reportDoc.RootElement.GetProperty("passed").GetBoolean());
            Assert.Equal(0, reportDoc.RootElement.GetProperty("failureCount").GetInt32());
        }

        // 2. Production gate (-RequireSigned) blocks unsigned-lab bundle fail-closed (QA-03)
        ProcessExecutionResult prodBlocked = await LifecycleTestFixture.RunPwshFileAsync(
            verifyScript,
            ["-ReleaseDir", releaseDir, "-RequireSigned", "-SkipSmokeTests"],
            _repoRoot);

        Assert.NotEqual(0, prodBlocked.ExitCode);
        Assert.Contains("BLOCKED (QA-03)", prodBlocked.CombinedOutput, StringComparison.Ordinal);

        // 3. Unlisted file on disk fails SHA256SUMS.txt verification
        string unlistedFile = Path.Combine(releaseDir, "Gateway", "unlisted-extra.txt");
        await File.WriteAllTextAsync(unlistedFile, "unlisted");
        ProcessExecutionResult unlistedVerify = await LifecycleTestFixture.RunPwshFileAsync(
            verifyScript,
            ["-ReleaseDir", releaseDir, "-SkipSmokeTests"],
            _repoRoot);
        Assert.NotEqual(0, unlistedVerify.ExitCode);
        Assert.Contains("Unlisted file on disk", unlistedVerify.CombinedOutput, StringComparison.Ordinal);
        File.Delete(unlistedFile);

        // 4. Debug symbol (.pdb) file in bundle fails NoDebugSymbols check
        string pdbFile = Path.Combine(releaseDir, "Gateway", "SqlTunnel.Gateway.pdb");
        await File.WriteAllTextAsync(pdbFile, "pdb-placeholder");
        ProcessExecutionResult pdbVerify = await LifecycleTestFixture.RunPwshFileAsync(
            verifyScript,
            ["-ReleaseDir", releaseDir, "-SkipSmokeTests"],
            _repoRoot);
        Assert.NotEqual(0, pdbVerify.ExitCode);
        Assert.Contains("NoDebugSymbols", pdbVerify.CombinedOutput, StringComparison.Ordinal);
        File.Delete(pdbFile);

        // 5. Tampered file fails SHA256SUMS.txt verification
        string targetFile = Path.Combine(releaseDir, "Gateway", "wwwroot", "index.html");
        await File.WriteAllTextAsync(targetFile, "<html>tampered</html>");

        ProcessExecutionResult tamperedVerify = await LifecycleTestFixture.RunPwshFileAsync(
            verifyScript,
            ["-ReleaseDir", releaseDir, "-SkipSmokeTests"],
            _repoRoot);

        Assert.NotEqual(0, tamperedVerify.ExitCode);
        Assert.Contains("Sha256Checksums", tamperedVerify.CombinedOutput, StringComparison.Ordinal);

        // 6. Tray executable --version smoke test works headlessly
        ProcessExecutionResult trayVersion = await LifecycleTestFixture.RunProcessAsync(
            Path.Combine(AppContext.BaseDirectory, "SqlTunnel.Tray.exe"),
            ["--version"],
            _repoRoot);
        Assert.Equal(0, trayVersion.ExitCode);
    }

    [Fact]
    public async Task InstallSqlTunnel_ReadsCanonicalStoreProperty_ForCurrentUserAndLocalMachineCerts()
    {
        string installScript = Path.Combine(_repoRoot, "scripts", "install", "Install-SqlTunnel.ps1");
        string clientExamplePath = Path.Combine(_repoRoot, "config", "client.example.json");
        string gatewayExamplePath = Path.Combine(_repoRoot, "config", "gateway.example.json");

        byte[] certRawBytes = CreateSelfSignedCertificateRawBytes($"CN=sqltunnel-sec004-{Guid.NewGuid():N}");
        using X509Certificate2 storeCert = X509CertificateLoader.LoadCertificate(certRawBytes);
        string certFp = ComputeSha256Hex(storeCert.RawData);

        using var userMyStore = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        userMyStore.Open(OpenFlags.ReadWrite);
        userMyStore.Add(storeCert);
        try
        {
            string cfgDir = Path.Combine(_tempRoot, "sec004-configs");
            Directory.CreateDirectory(cfgDir);

            // 1. Client config with multiple profiles referencing store="CurrentUser"
            JsonObject clientCurObj = JsonNode.Parse(await File.ReadAllTextAsync(clientExamplePath))!.AsObject();
            JsonArray profiles = clientCurObj["profiles"]!.AsArray();
            JsonObject firstProfile = profiles[0]!.AsObject();
            firstProfile["certificate"] = new JsonObject
            {
                ["store"] = "CurrentUser",
                ["fingerprintSha256"] = certFp
            };
            var secondProfile = JsonNode.Parse(firstProfile.ToJsonString())!.AsObject();
            secondProfile["id"] = "cloud-vm-secondary";
            profiles.Add(secondProfile);

            string clientCurPath = Path.Combine(cfgDir, "client-current-user.json");
            await File.WriteAllTextAsync(clientCurPath, clientCurObj.ToJsonString(IndentedJsonOptions));

            ProcessExecutionResult clientCurRes = await LifecycleTestFixture.RunPwshFileAsync(
                installScript,
                ["-Role", "Client", "-ConfigPath", clientCurPath, "-DryRun"],
                _repoRoot);

            Assert.True(clientCurRes.ExitCode == 0, clientCurRes.CombinedOutput);
            Assert.DoesNotContain("was not found in", clientCurRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);

            // 2. Gateway config referencing listener.certificate.store="CurrentUser"
            JsonObject gwCurObj = JsonNode.Parse(await File.ReadAllTextAsync(gatewayExamplePath))!.AsObject();
            gwCurObj["listener"]!.AsObject()["certificate"] = new JsonObject
            {
                ["store"] = "CurrentUser",
                ["fingerprintSha256"] = certFp
            };

            string gwCurPath = Path.Combine(cfgDir, "gateway-current-user.json");
            await File.WriteAllTextAsync(gwCurPath, gwCurObj.ToJsonString(IndentedJsonOptions));

            ProcessExecutionResult gwCurRes = await LifecycleTestFixture.RunPwshFileAsync(
                installScript,
                ["-Role", "Gateway", "-ConfigPath", gwCurPath, "-DryRun"],
                _repoRoot);

            Assert.True(gwCurRes.ExitCode == 0, gwCurRes.CombinedOutput);
            Assert.DoesNotContain("was not found in", gwCurRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);

            // 3. Same fingerprint with store="LocalMachine" must inspect Cert:\LocalMachine\My (not CurrentUser\My)
            JsonObject clientLmObj = JsonNode.Parse(clientCurObj.ToJsonString())!.AsObject();
            foreach (JsonNode? pNode in clientLmObj["profiles"]!.AsArray())
            {
                pNode!.AsObject()["certificate"]!.AsObject()["store"] = "LocalMachine";
            }

            string clientLmPath = Path.Combine(cfgDir, "client-local-machine.json");
            await File.WriteAllTextAsync(clientLmPath, clientLmObj.ToJsonString(IndentedJsonOptions));

            ProcessExecutionResult clientLmRes = await LifecycleTestFixture.RunPwshFileAsync(
                installScript,
                ["-Role", "Client", "-ConfigPath", clientLmPath, "-DryRun"],
                _repoRoot);

            Assert.True(clientLmRes.ExitCode == 0, clientLmRes.CombinedOutput);
            Assert.Contains(@"Cert:\LocalMachine\My", clientLmRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);

            // 4. Legacy unsupported 'storeLocation' property without canonical 'store' is rejected cleanly
            JsonObject legacyObj = JsonNode.Parse(clientCurObj.ToJsonString())!.AsObject();
            JsonObject certObj = legacyObj["profiles"]![0]!.AsObject()["certificate"]!.AsObject();
            certObj.Remove("store");
            certObj["storeLocation"] = "CurrentUser";

            string legacyPath = Path.Combine(cfgDir, "client-legacy-storelocation.json");
            await File.WriteAllTextAsync(legacyPath, legacyObj.ToJsonString(IndentedJsonOptions));

            ProcessExecutionResult legacyRes = await LifecycleTestFixture.RunPwshFileAsync(
                installScript,
                ["-Role", "Client", "-ConfigPath", legacyPath, "-DryRun"],
                _repoRoot);

            Assert.NotEqual(0, legacyRes.ExitCode);
            Assert.Contains("storeLocation", legacyRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            X509Certificate2Collection matches = userMyStore.Certificates.Find(
                X509FindType.FindByThumbprint,
                storeCert.Thumbprint,
                validOnly: false);
            foreach (X509Certificate2 match in matches)
            {
                userMyStore.Remove(match);
                match.Dispose();
            }
        }
    }

    [Fact]
    public async Task PublishScript_EliminatesPlaintextPfxCliPassword_SupportsDryRunAndUnsigned_AndListsCanonicalP2Exclusions()
    {
        string publishScript = Path.Combine(_repoRoot, "scripts", "publish.ps1");
        string publishText = await File.ReadAllTextAsync(publishScript);

        // OPS-002: canonical P2 exclusions matching ConfigValidator & ADR docs
        Assert.Contains("secondaryGateway, rdpVirtualChannel, agListenerRedirection", publishText, StringComparison.Ordinal);
        Assert.DoesNotContain("QUIC transport", publishText, StringComparison.OrdinalIgnoreCase);

        // SEC-005: Invoke-SignFile AST must never accept or pass /p or PlainPfxPassword
        string astCheckCmd = $@"
$ErrorActionPreference = 'Stop'
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{EscapePsSingleQuoted(publishScript)}', [ref]$tokens, [ref]$errs)
if ($errs -and $errs.Count -gt 0) {{ throw 'Parse errors found' }}
$fn = $ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SignFile' }}, $true) | Select-Object -First 1
if (-not $fn) {{ throw 'Invoke-SignFile not found' }}
$fnTokens = $tokens | Where-Object {{ $_.Extent.StartOffset -ge $fn.Extent.StartOffset -and $_.Extent.EndOffset -le $fn.Extent.EndOffset -and $_.Kind -ne 'Comment' }}
$stringConsts = $fn.FindAll({{ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }}, $true) | ForEach-Object {{ $_.Value }}
$vars = $fn.FindAll({{ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }}, $true) | ForEach-Object {{ $_.VariablePath.UserPath }}
if ($stringConsts -contains '/p' -or $stringConsts -contains '/f' -or ($vars -contains 'PlainPfxPassword') -or ($vars -contains 'Pfx')) {{
    throw 'Invoke-SignFile still references plaintext PFX CLI arguments'
}}
if ($stringConsts -notcontains '/sha1') {{
    throw 'Invoke-SignFile must sign via /sha1 thumbprint'
}}
if (-not $fnTokens) {{ throw 'No non-comment tokens in Invoke-SignFile' }}
Write-Output 'SIGN_AST_OK'
";
        ProcessExecutionResult astResult = await LifecycleTestFixture.RunPwshCommandAsync(astCheckCmd, _repoRoot);
        Assert.True(astResult.ExitCode == 0, astResult.CombinedOutput);
        Assert.Contains("SIGN_AST_OK", astResult.StandardOutput, StringComparison.Ordinal);

        // Parameter contract checks: -DryRun -Unsigned works, -Unsigned + -PfxPath rejects
        ProcessExecutionResult unsignedDry = await LifecycleTestFixture.RunPwshFileAsync(
            publishScript,
            ["-Version", "2.0.0", "-DryRun", "-Unsigned"],
            _repoRoot);
        Assert.True(unsignedDry.ExitCode == 0, unsignedDry.CombinedOutput);
        Assert.Contains("unsigned-lab", unsignedDry.StandardOutput, StringComparison.Ordinal);

        string pfxDir = Path.Combine(_tempRoot, "sec005-pfx");
        Directory.CreateDirectory(pfxDir);
        string pfxPath = Path.Combine(pfxDir, "codesign-test.pfx");
        const string pfxPwd = "Sec005-Test-Pwd!";
        (byte[] pfxBytes, string expectedThumbprint) = CreateCodeSigningPfxBytes($"CN=sqltunnel-sec005-{Guid.NewGuid():N}", pfxPwd);
        await File.WriteAllBytesAsync(pfxPath, pfxBytes);

        ProcessExecutionResult conflictRes = await LifecycleTestFixture.RunPwshFileAsync(
            publishScript,
            ["-Version", "2.0.0", "-DryRun", "-Unsigned", "-PfxPath", pfxPath],
            _repoRoot);
        Assert.NotEqual(0, conflictRes.ExitCode);

        // -DryRun with -PfxPath + -PfxPasswordEnvVar validates in memory without mutating CurrentUser\My
        string envVarName = "SQLTUNNEL_TEST_PFX_PWD_" + Guid.NewGuid().ToString("N")[..8];
        string dryRunPfxCmd = $@"
$ErrorActionPreference = 'Stop'
$env:{envVarName} = '{pfxPwd}'
try {{
    & '{EscapePsSingleQuoted(publishScript)}' -Version 2.0.0 -PfxPath '{EscapePsSingleQuoted(pfxPath)}' -PfxPasswordEnvVar '{envVarName}' -DryRun
}}
finally {{
    Remove-Item ""Env:\{envVarName}"" -ErrorAction SilentlyContinue
}}
";
        ProcessExecutionResult pfxDry = await LifecycleTestFixture.RunPwshCommandAsync(dryRunPfxCmd, _repoRoot);
        Assert.True(pfxDry.ExitCode == 0, pfxDry.CombinedOutput);
        Assert.Contains(expectedThumbprint, pfxDry.StandardOutput, StringComparison.OrdinalIgnoreCase);

        using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
        {
            store.Open(OpenFlags.ReadOnly);
            Assert.Empty(store.Certificates.Find(X509FindType.FindByThumbprint, expectedThumbprint, validOnly: false));
        }

        // Ephemeral store import + cleanup lifecycle leaves CurrentUser\My completely clean
        string ephemeralRoundTripCmd = $@"
$ErrorActionPreference = 'Stop'
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{EscapePsSingleQuoted(publishScript)}', [ref]$tokens, [ref]$errs)
foreach ($name in @('Resolve-PfxSecurePassword', 'Import-EphemeralSigningCertificate', 'Remove-EphemeralSigningCertificate')) {{
    $fn = $ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }}, $true) | Select-Object -First 1
    if (-not $fn) {{ throw ""Missing function $name"" }}
    Invoke-Expression $fn.Extent.Text
}}
$env:{envVarName} = '{pfxPwd}'
$ctx = $null
$sec = $null
try {{
    $sec = Resolve-PfxSecurePassword -EnvVarName '{envVarName}'
    $ctx = Import-EphemeralSigningCertificate -FilePath '{EscapePsSingleQuoted(pfxPath)}' -Password $sec
    $duringCount = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object {{ $_.Thumbprint -eq '{expectedThumbprint}' }}).Count
    Write-Output ""DURING=$duringCount""
}}
finally {{
    Remove-EphemeralSigningCertificate -Context $ctx
    if ($sec) {{ $sec.Dispose() }}
    Remove-Item ""Env:\{envVarName}"" -ErrorAction SilentlyContinue
}}
$afterCount = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object {{ $_.Thumbprint -eq '{expectedThumbprint}' }}).Count
Write-Output ""AFTER=$afterCount""
";
        ProcessExecutionResult ephemeralRes = await LifecycleTestFixture.RunPwshCommandAsync(ephemeralRoundTripCmd, _repoRoot);
        Assert.True(ephemeralRes.ExitCode == 0, ephemeralRes.CombinedOutput);
        Assert.Contains("DURING=1", ephemeralRes.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("AFTER=0", ephemeralRes.StandardOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UpgradeAndRollbackAtomicSwap_StagesSiblingDirAndRestoresOriginalOnMidSwapFailure()
    {
        string upgradeScript = Path.Combine(_repoRoot, "scripts", "upgrade", "Upgrade-SqlTunnel.ps1");
        string rollbackScript = Path.Combine(_repoRoot, "scripts", "rollback", "Rollback-SqlTunnel.ps1");

        foreach (string scriptPath in new[] { upgradeScript, rollbackScript })
        {
            string scriptText = await File.ReadAllTextAsync(scriptPath);
            Assert.DoesNotContain("Remove-Item -Recurse -Force", scriptText.Split("function Invoke-AtomicDirectorySwap")[1].Split("[System.IO.Directory]::Move")[0], StringComparison.Ordinal);
            Assert.Contains("Invoke-AtomicDirectorySwap", scriptText, StringComparison.Ordinal);

            string caseRoot = Path.Combine(_tempRoot, $"ops001-{Path.GetFileNameWithoutExtension(scriptPath)}");
            string installDir = Path.Combine(caseRoot, "InstallRoot");
            string sourceV2Dir = Path.Combine(caseRoot, "SourceV2");
            string sourceMissingExeDir = Path.Combine(caseRoot, "SourceMissingExe");
            Directory.CreateDirectory(installDir);
            Directory.CreateDirectory(sourceV2Dir);
            Directory.CreateDirectory(sourceMissingExeDir);

            await File.WriteAllTextAsync(Path.Combine(installDir, "SqlTunnel.Gateway.exe"), "v1-exe");
            await File.WriteAllTextAsync(Path.Combine(installDir, "old-only.txt"), "v1-marker");
            await File.WriteAllTextAsync(Path.Combine(sourceV2Dir, "SqlTunnel.Gateway.exe"), "v2-exe");
            await File.WriteAllTextAsync(Path.Combine(sourceV2Dir, "new-only.txt"), "v2-marker");
            await File.WriteAllTextAsync(Path.Combine(sourceMissingExeDir, "other.dll"), "partial");

            string extractPrefix = $@"
$ErrorActionPreference = 'Stop'
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{EscapePsSingleQuoted(scriptPath)}', [ref]$tokens, [ref]$errs)
$fn = $ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-AtomicDirectorySwap' }}, $true) | Select-Object -First 1
if (-not $fn) {{ throw 'Invoke-AtomicDirectorySwap missing' }}
Invoke-Expression $fn.Extent.Text
";

            // 1. Missing staged executable fails BEFORE touching $InstallRoot
            ProcessExecutionResult missingExeRes = await LifecycleTestFixture.RunPwshCommandAsync(
                extractPrefix + $@"
Invoke-AtomicDirectorySwap -SourceDir '{EscapePsSingleQuoted(sourceMissingExeDir)}' -TargetDir '{EscapePsSingleQuoted(installDir)}' -RequiredFileName 'SqlTunnel.Gateway.exe' -Stamp 't1'
",
                _repoRoot);
            Assert.NotEqual(0, missingExeRes.ExitCode);
            Assert.Contains("executable missing", missingExeRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("v1-exe", await File.ReadAllTextAsync(Path.Combine(installDir, "SqlTunnel.Gateway.exe")));
            Assert.Equal("v1-marker", await File.ReadAllTextAsync(Path.Combine(installDir, "old-only.txt")));
            Assert.Single(Directory.GetDirectories(caseRoot, "InstallRoot*"));

            // 2. Real exclusive file lock inside $InstallRoot fails safely without emptying/corrupting $InstallRoot
            string lockedFile = Path.Combine(installDir, "locked.bin");
            await File.WriteAllTextAsync(lockedFile, "locked-content");
            using (var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                ProcessExecutionResult lockedRes = await LifecycleTestFixture.RunPwshCommandAsync(
                    extractPrefix + $@"
Invoke-AtomicDirectorySwap -SourceDir '{EscapePsSingleQuoted(sourceV2Dir)}' -TargetDir '{EscapePsSingleQuoted(installDir)}' -RequiredFileName 'SqlTunnel.Gateway.exe' -Stamp 't2'
",
                    _repoRoot);
                Assert.NotEqual(0, lockedRes.ExitCode);
                Assert.Contains("swap error", lockedRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);
            }

            Assert.Equal("v1-exe", await File.ReadAllTextAsync(Path.Combine(installDir, "SqlTunnel.Gateway.exe")));
            Assert.Equal("v1-marker", await File.ReadAllTextAsync(Path.Combine(installDir, "old-only.txt")));
            Assert.Equal("locked-content", await File.ReadAllTextAsync(lockedFile));
            Assert.Single(Directory.GetDirectories(caseRoot, "InstallRoot*"));

            // 3. Simulated mid-swap failure AFTER $InstallRoot -> $OldDir synchronously moves $OldDir back to $InstallRoot
            ProcessExecutionResult midSwapFailRes = await LifecycleTestFixture.RunPwshCommandAsync(
                extractPrefix + $@"
Invoke-AtomicDirectorySwap -SourceDir '{EscapePsSingleQuoted(sourceV2Dir)}' -TargetDir '{EscapePsSingleQuoted(installDir)}' -RequiredFileName 'SqlTunnel.Gateway.exe' -Stamp 't3' -PreCommitHook {{ throw 'simulated-mid-swap-io-failure' }}
",
                _repoRoot);
            Assert.NotEqual(0, midSwapFailRes.ExitCode);
            Assert.Contains("simulated-mid-swap-io-failure", midSwapFailRes.CombinedOutput, StringComparison.Ordinal);
            Assert.Equal("v1-exe", await File.ReadAllTextAsync(Path.Combine(installDir, "SqlTunnel.Gateway.exe")));
            Assert.Equal("v1-marker", await File.ReadAllTextAsync(Path.Combine(installDir, "old-only.txt")));
            Assert.Single(Directory.GetDirectories(caseRoot, "InstallRoot*"));

            // 4. Happy-path swap commits v2 atomically and cleans up sibling staging/old directories
            ProcessExecutionResult happySwapRes = await LifecycleTestFixture.RunPwshCommandAsync(
                extractPrefix + $@"
Invoke-AtomicDirectorySwap -SourceDir '{EscapePsSingleQuoted(sourceV2Dir)}' -TargetDir '{EscapePsSingleQuoted(installDir)}' -RequiredFileName 'SqlTunnel.Gateway.exe' -Stamp 't4'
",
                _repoRoot);
            Assert.True(happySwapRes.ExitCode == 0, happySwapRes.CombinedOutput);
            Assert.Equal("v2-exe", await File.ReadAllTextAsync(Path.Combine(installDir, "SqlTunnel.Gateway.exe")));
            Assert.Equal("v2-marker", await File.ReadAllTextAsync(Path.Combine(installDir, "new-only.txt")));
            Assert.False(File.Exists(Path.Combine(installDir, "old-only.txt")));
            Assert.Single(Directory.GetDirectories(caseRoot, "InstallRoot*"));
        }
    }

    [Fact]
    public async Task UpgradeOfflineUpgradePolicy_BlocksSignedProductionWhenDisabled_UnlessEnabledOrForced()
    {
        string upgradeScript = Path.Combine(_repoRoot, "scripts", "upgrade", "Upgrade-SqlTunnel.ps1");
        string labRoot = Path.Combine(_tempRoot, "dead003-offline-upgrade");
        string installRoot = Path.Combine(labRoot, "install");
        string dataRoot = Path.Combine(labRoot, "data");
        string releaseDir = Path.Combine(labRoot, "release-1.1.0");

        SeedActiveInstallation(installRoot, dataRoot, version: "1.0.0");
        SeedStagedReleaseBundle(releaseDir, version: "1.1.0", _repoRoot, includeWebAndAllRoles: false);

        string gwInstallDir = Path.Combine(installRoot, "Gateway");
        string activeConfigPath = Path.Combine(dataRoot, "config.json");

        // Configure persisted config with features.offlineUpgrade = false
        await File.WriteAllTextAsync(
            activeConfigPath,
            """
            {
              "schemaVersion": 1,
              "role": "gateway",
              "features": {
                "offlineUpgrade": false
              }
            }
            """);

        // 1. Non-repair signed production mode blocks fail-closed with exit code 6 (FEATURE_DISABLED)
        ProcessExecutionResult blockedProd = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            ["-Role", "Gateway", "-ReleaseDir", releaseDir, "-InstallRoot", gwInstallDir, "-DataRoot", dataRoot, "-DryRun"],
            _repoRoot);

        Assert.Equal(6, blockedProd.ExitCode);
        Assert.Contains("FEATURE_DISABLED", blockedProd.CombinedOutput, StringComparison.Ordinal);
        Assert.Contains("offlineUpgrade", blockedProd.CombinedOutput, StringComparison.Ordinal);

        // 2. Lab mode (-AllowUnsignedLab) logs explicit bypass warning and continues DryRun
        ProcessExecutionResult labAllowed = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            ["-Role", "Gateway", "-ReleaseDir", releaseDir, "-InstallRoot", gwInstallDir, "-DataRoot", dataRoot, "-AllowUnsignedLab", "-DryRun"],
            _repoRoot);

        Assert.True(labAllowed.ExitCode == 0, labAllowed.CombinedOutput);
        Assert.Contains("AllowUnsignedLab", labAllowed.CombinedOutput, StringComparison.Ordinal);
        Assert.Contains("offlineUpgrade=false", labAllowed.CombinedOutput, StringComparison.Ordinal);

        // 3. Explicit -ForceOfflineUpgrade overrides features.offlineUpgrade=false in non-repair signed production mode
        ProcessExecutionResult forcedProd = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            ["-Role", "Gateway", "-ReleaseDir", releaseDir, "-InstallRoot", gwInstallDir, "-DataRoot", dataRoot, "-ForceOfflineUpgrade", "-DryRun"],
            _repoRoot);

        Assert.NotEqual(6, forcedProd.ExitCode);
        Assert.DoesNotContain("FEATURE_DISABLED", forcedProd.CombinedOutput, StringComparison.Ordinal);
        Assert.Contains("signature check failed", forcedProd.CombinedOutput, StringComparison.OrdinalIgnoreCase);

        // 4. -Repair mode is NOT blocked by features.offlineUpgrade=false
        ProcessExecutionResult repairAllowed = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            ["-Role", "Gateway", "-InstallRoot", gwInstallDir, "-DataRoot", dataRoot, "-Repair", "-DryRun"],
            _repoRoot);

        Assert.True(repairAllowed.ExitCode == 0, repairAllowed.CombinedOutput);

        // 5. Enabling features.offlineUpgrade=true permits non-repair signed production mode past the feature gate
        await File.WriteAllTextAsync(
            activeConfigPath,
            """
            {
              "schemaVersion": 1,
              "role": "gateway",
              "features": {
                "offlineUpgrade": true
              }
            }
            """);

        ProcessExecutionResult enabledProd = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            ["-Role", "Gateway", "-ReleaseDir", releaseDir, "-InstallRoot", gwInstallDir, "-DataRoot", dataRoot, "-DryRun"],
            _repoRoot);

        Assert.NotEqual(6, enabledProd.ExitCode);
        Assert.DoesNotContain("FEATURE_DISABLED", enabledProd.CombinedOutput, StringComparison.Ordinal);
        Assert.Contains("signature check failed", enabledProd.CombinedOutput, StringComparison.OrdinalIgnoreCase);
    }

    private static void CopyCompiledRoleBinaries(string targetDir, string roleName)
    {
        Directory.CreateDirectory(targetDir);
        string exeName = $"SqlTunnel.{roleName}.exe";
        string dllName = $"SqlTunnel.{roleName}.dll";
        File.Copy(Path.Combine(AppContext.BaseDirectory, exeName), Path.Combine(targetDir, exeName), overwrite: true);
        File.Copy(Path.Combine(AppContext.BaseDirectory, dllName), Path.Combine(targetDir, dllName), overwrite: true);
    }

    private static void SeedActiveInstallation(string installRoot, string dataRoot, string version)
    {
        string gwDir = Path.Combine(installRoot, "Gateway");
        CopyCompiledRoleBinaries(gwDir, "Gateway");
        Directory.CreateDirectory(dataRoot);
        Directory.CreateDirectory(Path.Combine(dataRoot, "state"));
        Directory.CreateDirectory(Path.Combine(dataRoot, "logs"));
        Directory.CreateDirectory(Path.Combine(dataRoot, "audit"));
        Directory.CreateDirectory(Path.Combine(dataRoot, "rollback"));

        byte[] exeBytes = File.ReadAllBytes(Path.Combine(gwDir, "SqlTunnel.Gateway.exe"));
        byte[] dllBytes = File.ReadAllBytes(Path.Combine(gwDir, "SqlTunnel.Gateway.dll"));
        string markerFile = Path.Combine(gwDir, "version.txt");
        File.WriteAllText(markerFile, version);
        byte[] markerBytes = File.ReadAllBytes(markerFile);

        File.WriteAllText(Path.Combine(dataRoot, "settings.json"), "{\"schemaVersion\":1,\"role\":\"gateway\"}");

        var manifest = new
        {
            schemaVersion = 1,
            role = "Gateway",
            instanceId = "default",
            version,
            serviceName = "SqlTunnelGateway",
            installRoot = gwDir,
            dataRoot,
            files = new Dictionary<string, string>
            {
                ["SqlTunnel.Gateway.exe"] = ComputeSha256Hex(exeBytes),
                ["SqlTunnel.Gateway.dll"] = ComputeSha256Hex(dllBytes),
                ["version.txt"] = ComputeSha256Hex(markerBytes)
            }
        };
        File.WriteAllText(
            Path.Combine(dataRoot, "install-manifest.json"),
            JsonSerializer.Serialize(manifest, IndentedJsonOptions));
    }

    private static void SeedRollbackSnapshot(
        string installRoot,
        string dataRoot,
        string rollbackSnapshotDir,
        string previousVersion,
        string targetVersion)
    {
        string gwDir = Path.Combine(installRoot, "Gateway");
        string binBackupDir = Path.Combine(rollbackSnapshotDir, "binaries");
        string cfgBackupDir = Path.Combine(rollbackSnapshotDir, "config");
        Directory.CreateDirectory(binBackupDir);
        Directory.CreateDirectory(cfgBackupDir);

        var binaryHashes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string file in Directory.GetFiles(gwDir, "*", SearchOption.AllDirectories))
        {
            string rel = Path.GetRelativePath(gwDir, file).Replace('\\', '/');
            string dest = Path.Combine(binBackupDir, rel.Replace('/', '\\'));
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            File.Copy(file, dest, overwrite: true);
            binaryHashes[rel] = ComputeSha256Hex(File.ReadAllBytes(dest));
        }

        string settingsSrc = Path.Combine(dataRoot, "settings.json");
        string settingsBackup = Path.Combine(cfgBackupDir, "settings.json");
        File.Copy(settingsSrc, settingsBackup, overwrite: true);
        File.Copy(Path.Combine(dataRoot, "install-manifest.json"), Path.Combine(cfgBackupDir, "install-manifest.json"), overwrite: true);

        var rollbackManifest = new
        {
            schemaVersion = 1,
            role = "Gateway",
            instanceId = "default",
            serviceName = "SqlTunnelGateway",
            serviceAccount = "NT SERVICE\\SqlTunnelGateway",
            installRoot = gwDir,
            dataRoot,
            previousVersion,
            targetVersion,
            previousWasRunning = false,
            createdAtUtc = "2026-11-24T12:00:00Z",
            configSha256 = ComputeSha256Hex(File.ReadAllBytes(settingsBackup)),
            binaryHashes
        };

        File.WriteAllText(
            Path.Combine(rollbackSnapshotDir, "rollback-manifest.json"),
            JsonSerializer.Serialize(rollbackManifest, IndentedJsonOptions));
    }

    private static void SeedActiveLiveInstallationWithoutSettings(string installRoot, string dataRoot, string version)
    {
        string cliDir = Path.Combine(installRoot, "Client");
        CopyCompiledRoleBinaries(cliDir, "Client");
        Directory.CreateDirectory(dataRoot);
        Directory.CreateDirectory(Path.Combine(dataRoot, "state"));
        Directory.CreateDirectory(Path.Combine(dataRoot, "logs"));
        Directory.CreateDirectory(Path.Combine(dataRoot, "audit"));
        Directory.CreateDirectory(Path.Combine(dataRoot, "rollback"));

        byte[] exeBytes = File.ReadAllBytes(Path.Combine(cliDir, "SqlTunnel.Client.exe"));
        byte[] dllBytes = File.ReadAllBytes(Path.Combine(cliDir, "SqlTunnel.Client.dll"));

        File.WriteAllText(Path.Combine(dataRoot, "config.json"), "{\"schemaVersion\":1,\"role\":\"client\",\"revision\":3}");
        File.WriteAllText(Path.Combine(dataRoot, "config.lkg.json"), "{\"schemaVersion\":1,\"role\":\"client\",\"revision\":2}");
        File.WriteAllText(Path.Combine(dataRoot, "intent-journal.json"), "{\"state\":\"committed\",\"revision\":3}");

        var manifest = new
        {
            schemaVersion = 1,
            role = "Client",
            instanceId = "default",
            version,
            serviceName = "SqlTunnelClient",
            installRoot = cliDir,
            dataRoot,
            files = new Dictionary<string, string>
            {
                ["SqlTunnel.Client.exe"] = ComputeSha256Hex(exeBytes),
                ["SqlTunnel.Client.dll"] = ComputeSha256Hex(dllBytes)
            }
        };
        File.WriteAllText(
            Path.Combine(dataRoot, "install-manifest.json"),
            JsonSerializer.Serialize(manifest, IndentedJsonOptions));
    }

    private static void SeedLiveRollbackSnapshotWithoutSettings(
        string installRoot,
        string dataRoot,
        string rollbackSnapshotDir,
        string previousVersion,
        string targetVersion)
    {
        string cliDir = Path.Combine(installRoot, "Client");
        string binBackupDir = Path.Combine(rollbackSnapshotDir, "binaries");
        string cfgBackupDir = Path.Combine(rollbackSnapshotDir, "config");
        Directory.CreateDirectory(binBackupDir);
        Directory.CreateDirectory(cfgBackupDir);

        var binaryHashes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string file in Directory.GetFiles(cliDir, "*", SearchOption.AllDirectories))
        {
            string rel = Path.GetRelativePath(cliDir, file).Replace('\\', '/');
            string dest = Path.Combine(binBackupDir, rel.Replace('/', '\\'));
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            File.Copy(file, dest, overwrite: true);
            binaryHashes[rel] = ComputeSha256Hex(File.ReadAllBytes(dest));
        }

        var configHashes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string cfgName in new[] { "config.json", "config.lkg.json", "intent-journal.json" })
        {
            string src = Path.Combine(dataRoot, cfgName);
            string dst = Path.Combine(cfgBackupDir, cfgName);
            File.Copy(src, dst, overwrite: true);
            configHashes[cfgName] = ComputeSha256Hex(File.ReadAllBytes(dst));
        }
        File.Copy(Path.Combine(dataRoot, "install-manifest.json"), Path.Combine(cfgBackupDir, "install-manifest.json"), overwrite: true);

        var rollbackManifest = new
        {
            schemaVersion = 1,
            role = "Client",
            instanceId = "default",
            serviceName = "SqlTunnelClient",
            serviceAccount = "NT SERVICE\\SqlTunnelClient",
            installRoot = cliDir,
            dataRoot,
            previousVersion,
            targetVersion,
            previousWasRunning = false,
            createdAtUtc = "2026-11-24T13:00:00Z",
            configSha256 = configHashes["config.json"],
            configHashes,
            binaryHashes
        };

        File.WriteAllText(
            Path.Combine(rollbackSnapshotDir, "rollback-manifest.json"),
            JsonSerializer.Serialize(rollbackManifest, IndentedJsonOptions));
    }

    private static void SeedStagedReleaseBundle(string releaseDir, string version, string repoRoot, bool includeWebAndAllRoles)
    {
        string gwDir = Path.Combine(releaseDir, "Gateway");
        CopyCompiledRoleBinaries(gwDir, "Gateway");
        File.WriteAllText(Path.Combine(gwDir, "version.txt"), version);

        if (includeWebAndAllRoles)
        {
            string gwWeb = Path.Combine(gwDir, "wwwroot");
            Directory.CreateDirectory(gwWeb);
            File.WriteAllText(Path.Combine(gwWeb, "index.html"), "<!doctype html><html><body>Gateway</body></html>");

            string cliDir = Path.Combine(releaseDir, "Client");
            string cliWeb = Path.Combine(cliDir, "wwwroot");
            CopyCompiledRoleBinaries(cliDir, "Client");
            Directory.CreateDirectory(cliWeb);
            File.WriteAllText(Path.Combine(cliWeb, "index.html"), "<!doctype html><html><body>Client</body></html>");

            string trayDir = Path.Combine(releaseDir, "Tray");
            CopyCompiledRoleBinaries(trayDir, "Tray");

            string cfgDir = Path.Combine(releaseDir, "config");
            Directory.CreateDirectory(cfgDir);
            File.Copy(Path.Combine(repoRoot, "config", "gateway.example.json"), Path.Combine(cfgDir, "gateway.example.json"), overwrite: true);
            File.Copy(Path.Combine(repoRoot, "config", "client.example.json"), Path.Combine(cfgDir, "client.example.json"), overwrite: true);

            foreach (string sub in new[] { "install", "uninstall", "upgrade", "rollback", "verify" })
            {
                string srcSub = Path.Combine(repoRoot, "scripts", sub);
                string dstSub = Path.Combine(releaseDir, "scripts", sub);
                Directory.CreateDirectory(dstSub);
                foreach (string ps1 in Directory.GetFiles(srcSub, "*.ps1"))
                {
                    File.Copy(ps1, Path.Combine(dstSub, Path.GetFileName(ps1)), overwrite: true);
                }
            }

            var sbom = new
            {
                bomFormat = "CycloneDX",
                specVersion = "1.5",
                serialNumber = $"urn:uuid:{Guid.NewGuid()}",
                version = 1,
                metadata = new
                {
                    timestamp = "2026-11-24T12:00:00Z",
                    component = new
                    {
                        type = "application",
                        name = "SqlTunnel",
                        version
                    }
                },
                components = new[]
                {
                    new
                    {
                        type = "library",
                        name = "JsonSchema.Net",
                        version = "7.0.0",
                        scope = "required",
                        purl = "pkg:nuget/JsonSchema.Net@7.0.0"
                    }
                }
            };
            File.WriteAllText(
                Path.Combine(releaseDir, "sbom.cdx.json"),
                JsonSerializer.Serialize(sbom, IndentedJsonOptions));
        }

        var releaseManifest = new
        {
            schemaVersion = 1,
            product = "SQL Tunnel Gateway",
            version,
            configuration = "Release",
            runtime = "win-x64",
            framework = "net10.0-windows",
            builtAtUtc = "2026-11-24T12:00:00Z",
            source = new { commit = "lab-test", branch = "feat/qa-windows", dirty = false },
            signing = new
            {
                signed = false,
                mode = "unsigned-lab",
                productionAllowed = false,
                reason = "Lab simulation bundle"
            },
            knownLimitations = new[]
            {
                "Unsigned lab build (mode: unsigned-lab); production deployment blocked per QA-03."
            },
            evidence = new
            {
                traceabilityMatrix = "docs/traceability.csv",
                acceptanceGates = "docs/acceptance.md",
                deploymentGuide = "docs/deployment-guide.md",
                sbom = "sbom.cdx.json",
                checksums = "SHA256SUMS.txt"
            },
            components = new[]
            {
                new
                {
                    name = "SqlTunnel.Gateway",
                    relativePath = "Gateway/SqlTunnel.Gateway.exe",
                    sha256 = ComputeSha256Hex(File.ReadAllBytes(Path.Combine(gwDir, "SqlTunnel.Gateway.exe")))
                }
            },
            sbom = "sbom.cdx.json",
            checksumsFile = "SHA256SUMS.txt"
        };

        File.WriteAllText(
            Path.Combine(releaseDir, "release-manifest.json"),
            JsonSerializer.Serialize(releaseManifest, IndentedJsonOptions));

        string checksumsPath = Path.Combine(releaseDir, "SHA256SUMS.txt");
        List<string> allFiles = Directory.GetFiles(releaseDir, "*", SearchOption.AllDirectories)
            .Where(f => !string.Equals(f, checksumsPath, StringComparison.OrdinalIgnoreCase))
            .OrderBy(f => Path.GetRelativePath(releaseDir, f).Replace('\\', '/'), StringComparer.Ordinal)
            .ToList();

        var sumLines = new List<string>(allFiles.Count);
        foreach (string file in allFiles)
        {
            string rel = Path.GetRelativePath(releaseDir, file).Replace('\\', '/');
            string sha = ComputeSha256Hex(File.ReadAllBytes(file));
            sumLines.Add($"{sha}  {rel}");
        }

        File.WriteAllLines(checksumsPath, sumLines, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private static string ComputeSha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static string EscapePsSingleQuoted(string value) =>
        value.Replace("'", "''", StringComparison.Ordinal);

    private static byte[] CreateSelfSignedCertificateRawBytes(string subjectName)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 cert = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        return cert.RawData;
    }

    private static (byte[] PfxBytes, string Thumbprint) CreateCodeSigningPfxBytes(string subjectName, string password)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var eku = new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, critical: false));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 cert = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        return (cert.Export(X509ContentType.Pfx, password), cert.Thumbprint);
    }
}
