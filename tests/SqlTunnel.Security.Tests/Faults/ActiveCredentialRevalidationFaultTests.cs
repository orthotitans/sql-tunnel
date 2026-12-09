namespace SqlTunnel.Security.Tests.Faults;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;
using SqlTunnel.Transport.Wss;
using Xunit;

/// <summary>
/// Security fault-injection tests for active 60s credential revalidation (expiry & revocation),
/// audit recording, unknown/unauthorized route equivalence, expiry warning thresholds, and WSS origin checks
/// (SEC-01..SEC-06, SEC-10, SEC-11, QA-06).
/// </summary>
public sealed class ActiveCredentialRevalidationFaultTests(FakePkiFixture pki) : IClassFixture<FakePkiFixture>, IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "sqltunnel-cred-fault-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try
            {
                Directory.Delete(_tempDir, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    [Fact]
    public async Task ActiveSession_FakeClockAdvancesPastCertExpiry_TerminatesCleanlyAndRecordsAudit()
    {
        Directory.CreateDirectory(_tempDir);
        await using var sql = new IsolatedSqlFixture();
        IPEndPoint echoEp = sql.StartLoopbackEchoServer();

        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var crlChecker = new CrlCertificateRevocationChecker(pki.CrlDer, clock);
        var certValidator = new TunnelCertificateValidator(clock, revocationChecker: crlChecker);
        using var auditSink = new JsonlAuditSink(_tempDir, new LoggingConfig(), clock);
        using var logStore = new StructuredLogEventStore(clock: clock);

        var trust = new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        var identity = new IdentityConfig("workstation-01", true, [pki.ClientAuthFingerprintSha256], ["sql-a"]);

        GatewayConfig config = SecurityFaultHelpers.CreateGatewayConfig(
            pki.GatewayServerFingerprintSha256,
            pki.RootCaFingerprintSha256,
            [route],
            [identity]);

        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);
        policy.Publish(config, generation: 1);

        var validationRequest = new CertificateValidationRequest(
            Certificate: pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            AllowedLeafFingerprintsSha256: new HashSet<string>(StringComparer.Ordinal) { pki.ClientAuthFingerprintSha256 },
            TrustedRootCertificatesOverride: [pki.RootCa]);

        int revalidationChecks = 0;
        var firstCheckPassed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var engineOptions = new GatewayForwardingOptions
        {
            CredentialRevalidationInterval = TimeSpan.FromMilliseconds(30),
            ActiveCredentialValidator = async (_, routeId, ct) =>
            {
                int count = Interlocked.Increment(ref revalidationChecks);
                CertificateValidationResult res = certValidator.Validate(validationRequest);
                if (res.IsValid)
                {
                    firstCheckPassed.TrySetResult();
                    return true;
                }

                await auditSink.WriteAsync(
                    new AuditEvent(
                        Guid.NewGuid(),
                        Guid.NewGuid(),
                        clock.UtcNow,
                        "system:revalidation",
                        AuditActions.CertificateValidationFailed,
                        $"route:{routeId}",
                        "revoked_active_session",
                        config.Revision,
                        ErrorCode.TlsValidationFailed,
                        res.FailureReason),
                    ct);
                return false;
            }
        };

        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, dialer, new BoundedDuplexRelay(), clock, logStore, engineOptions);

        (FaultSocketDuplex client, FaultSocketDuplex gw) =
            await FaultSocketDuplex.CreateConnectedPairAsync("workstation-01", pki.ClientAuthFingerprintSha256);

        await using (client)
        await using (gw)
        {
            Task handleTask = engine.HandleConnectionAsync(gw, CancellationToken.None);

            await client.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(client.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.True(Stg1Constants.IsAck(status, reason));

            // Confirm traffic relays cleanly before expiry.
            byte[] payload = "BEFORE-EXPIRY"u8.ToArray();
            await client.Stream.WriteAsync(payload);
            byte[] echoed = new byte[payload.Length];
            await SecurityFaultHelpers.ReadExactAsync(client.Stream, echoed);
            Assert.Equal(payload, echoed);

            // Wait for at least one successful revalidation tick, then advance FakeClock past cert NotAfter.
            await firstCheckPassed.Task.WaitAsync(TimeSpan.FromSeconds(5));
            clock.SetUtcNow(new DateTimeOffset(pki.ClientAuthCert.NotAfter.ToUniversalTime(), TimeSpan.Zero).AddSeconds(5));

            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            await SecurityFaultHelpers.AssertClosedAsync(client.Stream);
            Assert.True(revalidationChecks >= 2);
            Assert.Equal(0, sessions.ActiveCount);

            PagedResult<LogEventRecord> logs = logStore.Query(new LogQueryFilter(Level: LogSeverity.Warning));
            Assert.Contains(logs.Items, l => l.EventId == "GW_CREDENTIAL_REVOKED" && l.RouteId == "sql-a");

            string auditFile = Assert.Single(Directory.GetFiles(_tempDir, "audit-*.jsonl"));
            AuditChainVerificationResult chain = JsonlAuditSink.VerifyFileChain(auditFile);
            Assert.True(chain.IsValid, chain.FailureReason);
            string auditText = await File.ReadAllTextAsync(auditFile);
            Assert.Contains(AuditActions.CertificateValidationFailed, auditText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ActiveSession_RevocationCheckerFlipsToRevoked_TerminatesCleanlyAndRecordsAudit()
    {
        Directory.CreateDirectory(_tempDir);
        await using var sql = new IsolatedSqlFixture();
        IPEndPoint echoEp = sql.StartLoopbackEchoServer();

        var clock = new FakeClock(DateTimeOffset.UtcNow);
        bool isRevoked = false;
        var dynamicChecker = new DelegateRevocationChecker((_, _, _) =>
            Volatile.Read(ref isRevoked)
                ? new RevocationCheckResult(RevocationCheckOutcome.Revoked, "Leaf certificate revoked by CA.")
                : new RevocationCheckResult(RevocationCheckOutcome.Good));

        var certValidator = new TunnelCertificateValidator(clock, revocationChecker: dynamicChecker);
        using var auditSink = new JsonlAuditSink(_tempDir, new LoggingConfig(), clock);
        using var logStore = new StructuredLogEventStore(clock: clock);

        var trust = new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        var identity = new IdentityConfig("workstation-01", true, [pki.ClientAuthFingerprintSha256], ["sql-a"]);

        GatewayConfig config = SecurityFaultHelpers.CreateGatewayConfig(
            pki.GatewayServerFingerprintSha256,
            pki.RootCaFingerprintSha256,
            [route],
            [identity]);

        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);
        policy.Publish(config, generation: 1);

        var validationRequest = new CertificateValidationRequest(
            Certificate: pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [pki.RootCa]);

        var goodCheckSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var engineOptions = new GatewayForwardingOptions
        {
            CredentialRevalidationInterval = TimeSpan.FromMilliseconds(30),
            ActiveCredentialValidator = async (_, routeId, ct) =>
            {
                CertificateValidationResult res = certValidator.Validate(validationRequest);
                if (res.IsValid)
                {
                    goodCheckSeen.TrySetResult();
                    return true;
                }

                await auditSink.WriteAsync(
                    new AuditEvent(
                        Guid.NewGuid(),
                        Guid.NewGuid(),
                        clock.UtcNow,
                        "system:revalidation",
                        AuditActions.SessionTerminated,
                        $"route:{routeId}",
                        "revoked",
                        config.Revision,
                        ErrorCode.TlsValidationFailed,
                        res.FailureReason),
                    ct);
                return false;
            }
        };

        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, dialer, new BoundedDuplexRelay(), clock, logStore, engineOptions);

        (FaultSocketDuplex client, FaultSocketDuplex gw) =
            await FaultSocketDuplex.CreateConnectedPairAsync("workstation-01", pki.ClientAuthFingerprintSha256);

        await using (client)
        await using (gw)
        {
            Task handleTask = engine.HandleConnectionAsync(gw, CancellationToken.None);

            await client.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(client.Stream, CancellationToken.None);
            Assert.True(ok && Stg1Constants.IsAck(status, reason));

            await goodCheckSeen.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Volatile.Write(ref isRevoked, true);

            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            await SecurityFaultHelpers.AssertClosedAsync(client.Stream);
            Assert.Equal(0, sessions.ActiveCount);

            PagedResult<LogEventRecord> logs = logStore.Query(new LogQueryFilter(Level: LogSeverity.Warning));
            Assert.Contains(logs.Items, l => l.EventId == "GW_CREDENTIAL_REVOKED");

            string auditFile = Assert.Single(Directory.GetFiles(_tempDir, "audit-*.jsonl"));
            Assert.Contains(AuditActions.SessionTerminated, await File.ReadAllTextAsync(auditFile), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task UnknownIdentityAndUnauthorizedRoute_ReturnIdenticalGenericDenial_WithZeroDnsLookups()
    {
        var routeA = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "sql-a.internal.example", 1433, ["10.0.0.0/8"], true, false);
        var routeB = new RouteConfig("sql-b", "SQL B", RouteEnvironment.Test, "sql-b.internal.example", 1433, ["10.0.0.0/8"], true, false);
        var idA = new IdentityConfig("id-a", true, [pki.ClientAuthFingerprintSha256], ["sql-a"]);

        GatewayConfig config = SecurityFaultHelpers.CreateGatewayConfig(
            pki.GatewayServerFingerprintSha256,
            pki.RootCaFingerprintSha256,
            [routeA, routeB],
            [idA]);

        var clock = new FakeClock();
        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);
        policy.Publish(config, generation: 1);

        var dns = new FaultTestDnsResolver((_, _) => Task.FromResult(new[] { IPAddress.Parse("10.0.0.5") }));
        var dialer = new PolicyCheckedTargetDialer(dns);
        var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, dialer, new BoundedDuplexRelay(), clock);

        // 1. Unknown fingerprint -> 1/1 Denied, 0 DNS calls.
        await AssertDenied1_1Async(engine, "unknown-fp", new string('F', 64), "sql-a");
        // 2. Authorized identity asking for ungranted route -> 1/1 Denied, 0 DNS calls.
        await AssertDenied1_1Async(engine, "id-a", pki.ClientAuthFingerprintSha256, "sql-b");
        // 3. Authorized identity asking for non-existent route -> 1/1 Denied, 0 DNS calls.
        await AssertDenied1_1Async(engine, "id-a", pki.ClientAuthFingerprintSha256, "sql-does-not-exist");

        Assert.Equal(0, dns.CallCount);
    }

    [Fact]
    public async Task TransportSecurity_EnforcesWssFeatureGatePathPreTlsSourceCidr_AndStrictCertNoTofu()
    {
        var trust = new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var listenerConfig = new ListenerConfig(
            "127.0.0.1",
            0,
            TransportKind.WebSocket,
            ["10.99.0.0/16"],
            new CertificateRef(CertificateStoreLocation.CurrentUser, pki.GatewayServerFingerprintSha256),
            trust,
            Stg1Constants.WebSocketPath);

        var validatorClock = new FakeClock(DateTimeOffset.UtcNow);
        var certValidatorForGateway = new TunnelCertificateValidator(
            validatorClock,
            revocationChecker: new CrlCertificateRevocationChecker(pki.CrlDer, validatorClock));

        int validatorCalls = 0;
        var rejectedIps = new List<IPAddress>();
        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = (cert, _, _, ctx) =>
            {
                Interlocked.Increment(ref validatorCalls);
                return certValidatorForGateway.Validate(new CertificateValidationRequest(
                    Certificate: cert,
                    Role: CertificateValidationRole.Client,
                    Trust: ctx.Trust,
                    TrustedRootCertificatesOverride: [pki.RootCa])).IsValid;
            },
            OnPreTlsRejected = ip => rejectedIps.Add(ip)
        };

        // 1. WSS listener rejects disabled feature & non-canonical path.
        TransportException disabledEx = Assert.Throws<TransportException>(() =>
            new WssTransportListener("wss-off", listenerConfig, new LimitsConfig(), FeaturesConfig.DefaultP0, serverOptions));
        Assert.Equal(ErrorCode.FeatureDisabled, disabledEx.ErrorCode);

        TransportException badPathEx = Assert.Throws<TransportException>(() =>
            new WssTransportListener(
                "wss-bad-path",
                listenerConfig with { WebSocketPath = "/evil" },
                new LimitsConfig(),
                new FeaturesConfig(WebSocket: true),
                serverOptions));
        Assert.Equal(ErrorCode.InvalidConfig, badPathEx.ErrorCode);

        // 2. Pre-TLS source CIDR filter rejects 127.0.0.1 before TLS handshake.
        await using var listener = new WssTransportListener(
            "wss-cidr",
            listenerConfig,
            new LimitsConfig(),
            new FeaturesConfig(WebSocket: true),
            serverOptions);
        await listener.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);

        var connector = new WssTransportConnector(
            new LimitsConfig(),
            new FeaturesConfig(WebSocket: true),
            new TlsTransportClientOptions
            {
                CertificateResolver = _ => pki.ClientAuthCert,
                PeerCertificateValidator = (cert, _, _, ctx) => certValidatorForGateway.Validate(new CertificateValidationRequest(
                    Certificate: cert,
                    Role: CertificateValidationRole.Server,
                    Trust: ctx.Trust,
                    ExpectedServerName: ctx.ExpectedServerName,
                    TrustedRootCertificatesOverride: [pki.RootCa])).IsValid
            });

        var profile = new ProfileConfig(
            "gw-wss",
            "WSS GW",
            "127.0.0.1",
            listener.BoundEndpoint!.Port,
            TransportKind.WebSocket,
            "gateway.internal.example",
            new CertificateRef(CertificateStoreLocation.CurrentUser, pki.ClientAuthFingerprintSha256),
            trust,
            Stg1Constants.WebSocketPath);

        await Assert.ThrowsAsync<TransportException>(() => connector.ConnectAsync(profile, IPAddress.Loopback, CancellationToken.None));
        Assert.Equal(0, validatorCalls);
        Assert.Contains(IPAddress.Loopback, rejectedIps);

        // 3. No TOFU / strict certificate checks: unknown root, expired, wrong EKU, revoked, and hostname mismatch all fail closed.
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var crlChecker = new CrlCertificateRevocationChecker(pki.CrlDer, clock);
        var certValidator = new TunnelCertificateValidator(clock, revocationChecker: crlChecker);

        Assert.False(certValidator.Validate(new CertificateValidationRequest(
            pki.UntrustedClientCert, CertificateValidationRole.Client, trust, TrustedRootCertificatesOverride: [pki.RootCa])).IsValid);
        Assert.False(certValidator.Validate(new CertificateValidationRequest(
            pki.ExpiredClientCert, CertificateValidationRole.Client, trust, TrustedRootCertificatesOverride: [pki.RootCa])).IsValid);
        Assert.False(certValidator.Validate(new CertificateValidationRequest(
            pki.WrongEkuCert, CertificateValidationRole.Client, trust, TrustedRootCertificatesOverride: [pki.RootCa])).IsValid);
        Assert.False(certValidator.Validate(new CertificateValidationRequest(
            pki.RevokedClientCert, CertificateValidationRole.Client, trust, TrustedRootCertificatesOverride: [pki.RootCa])).IsValid);
        Assert.False(certValidator.Validate(new CertificateValidationRequest(
            pki.GatewayServerCert, CertificateValidationRole.Server, trust, ExpectedServerName: "spoofed-gateway.example", TrustedRootCertificatesOverride: [pki.RootCa])).IsValid);
    }

    [Fact]
    public void WindowsTrustedRootProvider_ScopesCurrentUserStoreToNonService_AndDisposesEnumeratedCertificates()
    {
        // 1. Windows Service context: never consults CurrentUser\Root, and disposes every non-matching cert in LocalMachine\Root.
        {
            var queriedLocations = new List<StoreLocation>();
            var lmNonMatch1 = new X509Certificate2(pki.UntrustedRootCa);
            var lmNonMatch2 = new X509Certificate2(pki.GatewayServerCert);
            using var cuOnlyRoot = new X509Certificate2(pki.RootCa);

            var serviceProvider = new WindowsTrustedRootProvider(
                includeCurrentUserStore: null,
                isWindowsService: () => true,
                storeCertificateReader: (_, location) =>
                {
                    queriedLocations.Add(location);
                    return location == StoreLocation.LocalMachine
                        ? new X509Certificate2Collection { lmNonMatch1, lmNonMatch2 }
                        : new X509Certificate2Collection { cuOnlyRoot };
                });

            Assert.False(serviceProvider.IncludeCurrentUserStore);
            IReadOnlyList<X509Certificate2> resolved = serviceProvider.ResolveTrustedRoots([pki.RootCaFingerprintSha256]);
            Assert.Empty(resolved);
            Assert.Equal([StoreLocation.LocalMachine], queriedLocations);
            Assert.Throws<System.Security.Cryptography.CryptographicException>(() => _ = lmNonMatch1.RawData);
            Assert.Throws<System.Security.Cryptography.CryptographicException>(() => _ = lmNonMatch2.RawData);
            Assert.Equal(pki.RootCa.Thumbprint, cuOnlyRoot.Thumbprint);
        }

        // 2. Non-service context: consults LocalMachine\Root then CurrentUser\Root, disposes ALL enumerated store certs,
        //    and returns fresh caller-owned certificates.
        {
            var queriedLocations = new List<StoreLocation>();
            var lmNonMatch = new X509Certificate2(pki.UntrustedRootCa);
            var cuNonMatch = new X509Certificate2(pki.ClientAuthCert);
            var cuMatch = new X509Certificate2(pki.RootCa);

            var userProvider = new WindowsTrustedRootProvider(
                includeCurrentUserStore: null,
                isWindowsService: () => false,
                storeCertificateReader: (_, location) =>
                {
                    queriedLocations.Add(location);
                    return location == StoreLocation.LocalMachine
                        ? new X509Certificate2Collection { lmNonMatch }
                        : new X509Certificate2Collection { cuNonMatch, cuMatch };
                });

            Assert.True(userProvider.IncludeCurrentUserStore);
            IReadOnlyList<X509Certificate2> resolved = userProvider.ResolveTrustedRoots([pki.RootCaFingerprintSha256]);
            try
            {
                X509Certificate2 matchedRoot = Assert.Single(resolved);
                Assert.Equal(pki.RootCa.Thumbprint, matchedRoot.Thumbprint);
                Assert.Equal([StoreLocation.LocalMachine, StoreLocation.CurrentUser], queriedLocations);
                Assert.Throws<System.Security.Cryptography.CryptographicException>(() => _ = lmNonMatch.RawData);
                Assert.Throws<System.Security.Cryptography.CryptographicException>(() => _ = cuNonMatch.RawData);
                Assert.Throws<System.Security.Cryptography.CryptographicException>(() => _ = cuMatch.RawData);
            }
            finally
            {
                foreach (X509Certificate2 cert in resolved)
                {
                    cert.Dispose();
                }
            }
        }

        // 3. Explicit includeCurrentUserStore: false overrides non-service detector.
        {
            var queriedLocations = new List<StoreLocation>();
            var explicitProvider = new WindowsTrustedRootProvider(
                includeCurrentUserStore: false,
                isWindowsService: () => false,
                storeCertificateReader: (_, location) =>
                {
                    queriedLocations.Add(location);
                    return [];
                });

            Assert.False(explicitProvider.IncludeCurrentUserStore);
            _ = explicitProvider.ResolveTrustedRoots([pki.RootCaFingerprintSha256]);
            Assert.Equal([StoreLocation.LocalMachine], queriedLocations);
        }
    }

    private static async Task AssertDenied1_1Async(
        GatewayForwardingEngine engine,
        string identityId,
        string fingerprint,
        string routeId)
    {
        (FaultSocketDuplex client, FaultSocketDuplex gw) =
            await FaultSocketDuplex.CreateConnectedPairAsync(identityId, fingerprint);
        await using (client)
        await using (gw)
        {
            Task handleTask = engine.HandleConnectionAsync(gw, CancellationToken.None);
            await client.Stream.WriteAsync(Stg1WireCodec.EncodeRequest(routeId, Guid.NewGuid()));
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(client.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.Denied, status);
            Assert.Equal((byte)Stg1Reason.Denied, reason);
            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    private sealed class DelegateRevocationChecker(
        Func<X509Certificate2, IReadOnlyList<X509Certificate2>, TrustConfig, RevocationCheckResult> callback)
        : ICertificateRevocationChecker
    {
        public RevocationCheckResult CheckRevocation(
            X509Certificate2 leafCertificate,
            IReadOnlyList<X509Certificate2> chainCertificates,
            TrustConfig trustConfig) => callback(leafCertificate, chainCertificates, trustConfig);
    }
}
