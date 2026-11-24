namespace SqlTunnel.Security.Tests.Faults;

using System.Buffers.Binary;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Endpoints;
using SqlTunnel.Management.Hosting;
using SqlTunnel.Management.Pipe;
using SqlTunnel.TestFixtures;
using Xunit;

/// <summary>
/// Comprehensive Management HTTP, Named Pipe, RBAC, feature-gate, rate-limit,
/// and secret-redaction fault matrix (SEC-03, SEC-09, SEC-10, SEC-13, MGT-01, MGT-11, MGT-12, QA-06).
/// </summary>
public sealed class ManagementHttpAndPipeFaultMatrixTests : IDisposable
{
    private const string AdminSid = "S-1-5-21-1000-2000-3000-1001";
    private const string OperatorSid = "S-1-5-21-1000-2000-3000-1002";
    private const string AdminRole = "SqlTunnelAdmins";
    private const string OperatorRole = "SqlTunnelOperators";

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "sqltunnel-mgt-fault-" + Guid.NewGuid().ToString("N"));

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
    public async Task ManagementHttpHost_SecurityFaultMatrix_HostOriginCsrfCorsOversizeOperatorAndFeatureDisabled()
    {
        Directory.CreateDirectory(_tempDir);
        int port = SecurityFaultHelpers.FindFreeLoopbackPort();
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 18, 0, 0, TimeSpan.Zero));
        await using HttpHostFixture host = await HttpHostFixture.StartAsync(_tempDir, port, clock, FeaturesConfig.DefaultP0);

        // 1. Evil Host header -> 403 ORIGIN_DENIED + zero Access-Control-* headers
        using (var req = CreateAuthRequest(HttpMethod.Get, "/api/v1/status", AdminSid, AdminRole, port))
        {
            req.Headers.Host = $"evil.rebind.attacker:{port}";
            using HttpResponseMessage resp = await host.Client.SendAsync(req);
            await AssertProblemAsync(resp, HttpStatusCode.Forbidden, ErrorCode.OriginDenied);
        }

        // 2. Cross-origin Origin header -> 403 ORIGIN_DENIED + zero Access-Control-* headers
        string adminCsrf = await host.FetchCsrfAsync(AdminSid, AdminRole);
        using (var req = CreateAuthRequest(HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, port, adminCsrf, "{\"invalid\":true}"))
        {
            req.Headers.Remove("Origin");
            req.Headers.Add("Origin", "https://attacker.example");
            using HttpResponseMessage resp = await host.Client.SendAsync(req);
            await AssertProblemAsync(resp, HttpStatusCode.Forbidden, ErrorCode.OriginDenied);
        }

        // 3. Missing, cross-user, and expired X-CSRF-Token -> 403 ACCESS_DENIED
        using (var missingCsrfReq = CreateAuthRequest(HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, port, null, "{}"))
        {
            using HttpResponseMessage resp = await host.Client.SendAsync(missingCsrfReq);
            await AssertProblemAsync(resp, HttpStatusCode.Forbidden, ErrorCode.AccessDenied);
        }

        string operatorCsrf = await host.FetchCsrfAsync(OperatorSid, OperatorRole);
        using (var crossUserCsrfReq = CreateAuthRequest(HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, port, operatorCsrf, "{}"))
        {
            using HttpResponseMessage resp = await host.Client.SendAsync(crossUserCsrfReq);
            await AssertProblemAsync(resp, HttpStatusCode.Forbidden, ErrorCode.AccessDenied);
        }

        clock.Advance(TimeSpan.FromMinutes(31));
        using (var expiredCsrfReq = CreateAuthRequest(HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, port, adminCsrf, "{}"))
        {
            using HttpResponseMessage resp = await host.Client.SendAsync(expiredCsrfReq);
            await AssertProblemAsync(resp, HttpStatusCode.Forbidden, ErrorCode.AccessDenied);
        }

        // Refresh CSRF token after clock advance
        adminCsrf = await host.FetchCsrfAsync(AdminSid, AdminRole);
        operatorCsrf = await host.FetchCsrfAsync(OperatorSid, OperatorRole);

        // 4. > 1 MiB body -> 413 (use Expect: 100-continue so Kestrel can reject on Content-Length cleanly before full body flush)
        string oversized = new('x', (1024 * 1024) + 512);
        using (var largeReq = CreateAuthRequest(HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, port, adminCsrf, oversized))
        {
            largeReq.Headers.ExpectContinue = true;
            using HttpResponseMessage resp = await host.Client.SendAsync(largeReq);
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, resp.StatusCode);
            AssertNoCorsAndSecurityHeaders(resp);
        }

        // 5. Operator denied all admin endpoints -> 403 ACCESS_DENIED
        (HttpMethod Method, string Path, string? Body)[] adminOnlyCalls =
        [
            (HttpMethod.Get, "/api/v1/config", null),
            (HttpMethod.Put, "/api/v1/config", "{}"),
            (HttpMethod.Post, "/api/v1/config/validate", "{}"),
            (HttpMethod.Post, "/api/v1/routes/sql-a/drain?seconds=30", null),
            (HttpMethod.Post, "/api/v1/sessions/11111111-1111-1111-1111-111111111111/terminate", null),
            (HttpMethod.Post, "/api/v1/profiles/import-preview", "{}"),
            (HttpMethod.Get, "/api/v1/profiles/export", null),
            (HttpMethod.Post, "/api/v1/audit/export", null)
        ];

        foreach ((HttpMethod method, string path, string? body) in adminOnlyCalls)
        {
            using var req = CreateAuthRequest(method, path, OperatorSid, OperatorRole, port, operatorCsrf, body);
            if (method == HttpMethod.Put)
            {
                req.Headers.TryAddWithoutValidation("If-Match", "\"1\"");
            }

            using HttpResponseMessage resp = await host.Client.SendAsync(req);
            await AssertProblemAsync(resp, HttpStatusCode.Forbidden, ErrorCode.AccessDenied);
        }

        // 6. Feature-disabled endpoints when P0-only -> FEATURE_DISABLED
        (HttpMethod Method, string Path, string? Body)[] featureGatedCalls =
        [
            (HttpMethod.Post, "/api/v1/routes/sql-a/drain?seconds=60", null),
            (HttpMethod.Post, "/api/v1/profiles/import-preview", "{}"),
            (HttpMethod.Get, "/api/v1/profiles/export", null),
            (HttpMethod.Post, "/api/v1/support/export", null),
            (HttpMethod.Post, "/api/v1/audit/export", null)
        ];

        foreach ((HttpMethod method, string path, string? body) in featureGatedCalls)
        {
            using var req = CreateAuthRequest(method, path, AdminSid, AdminRole, port, adminCsrf, body);
            using HttpResponseMessage resp = await host.Client.SendAsync(req);
            TunnelProblem problem = await AssertProblemAsync(resp, HttpStatusCode.Conflict, ErrorCode.FeatureDisabled);
            Assert.Equal("urn:sqltunnel:error:FEATURE_DISABLED", problem.Type);
        }
    }

    [Fact]
    public async Task ManagementSecurityMiddleware_Enforces10PerMinuteWriteRateLimit_StripsCors_AndRejectsStreamedOversize()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 19, 0, 0, TimeSpan.Zero));
        var csrf = new CsrfTokenService(clock);
        var roleResolver = new FixedMapRoleResolver();
        var options = new ManagementSecurityOptions { BindAddress = "127.0.0.1", Port = 8787 };
        int downstreamCalls = 0;

        var middleware = new ManagementSecurityMiddleware(
            async ctx =>
            {
                Interlocked.Increment(ref downstreamCalls);
                // Simulate buggy downstream trying to add CORS headers; middleware must strip them.
                ctx.Response.Headers["Access-Control-Allow-Origin"] = "*";
                ctx.Response.Headers["Access-Control-Allow-Methods"] = "POST, PUT";
                using var ms = new MemoryStream();
                await ctx.Request.Body.CopyToAsync(ms, ctx.RequestAborted);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
            },
            options,
            roleResolver,
            csrf,
            clock);

        string token = csrf.IssueToken(AdminSid);

        // 10 writes within 1 minute succeed and have zero Access-Control-* headers.
        for (int i = 0; i < 10; i++)
        {
            DefaultHttpContext ctx = CreateMiddlewareContext(HttpMethods.Post, "127.0.0.1:8787", "http://127.0.0.1:8787", AdminSid, token);
            await middleware.InvokeAsync(ctx);
            Assert.Equal(StatusCodes.Status200OK, ctx.Response.StatusCode);
            Assert.DoesNotContain(ctx.Response.Headers.Keys, k => k.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(10, downstreamCalls);

        // 11th write within 60s -> 429 RATE_LIMITED with Retry-After.
        DefaultHttpContext limitedCtx = CreateMiddlewareContext(HttpMethods.Post, "127.0.0.1:8787", "http://127.0.0.1:8787", AdminSid, token);
        await middleware.InvokeAsync(limitedCtx);
        Assert.Equal(StatusCodes.Status429TooManyRequests, limitedCtx.Response.StatusCode);
        Assert.True(limitedCtx.Response.Headers.ContainsKey("Retry-After"));
        limitedCtx.Response.Body.Position = 0;
        TunnelProblem? rateProblem = await JsonSerializer.DeserializeAsync<TunnelProblem>(limitedCtx.Response.Body, TunnelJsonOptions.Default);
        Assert.NotNull(rateProblem);
        Assert.Equal(ErrorCode.RateLimited, rateProblem.Code);

        // Advance past window and test > 1 MiB chunked/streamed body without Content-Length -> 413.
        clock.Advance(TimeSpan.FromSeconds(51));
        DefaultHttpContext streamedLargeCtx = CreateMiddlewareContext(HttpMethods.Put, "127.0.0.1:8787", "http://127.0.0.1:8787", AdminSid, token);
        streamedLargeCtx.Request.Body = new MemoryStream(new byte[(1024 * 1024) + 1]);
        await middleware.InvokeAsync(streamedLargeCtx);
        Assert.Equal(StatusCodes.Status413PayloadTooLarge, streamedLargeCtx.Response.StatusCode);
    }

    [Fact]
    public async Task NamedPipe_RejectsOver64KiBFrames_FeatureDisabled_AndOperatorAdminEscalation()
    {
        Directory.CreateDirectory(_tempDir);
        string instanceId = $"pipe-fault-{Guid.NewGuid():N}"[..24];
        var clock = new FakeClock();
        string fp = new('A', 64);

        GatewayConfig config = SecurityFaultHelpers.CreateGatewayConfig(
            fp,
            fp,
            [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal.example", 1433, ["10.20.1.0/24"], true, false)],
            [new IdentityConfig("id-a", true, [fp], ["sql-a"])],
            features: FeaturesConfig.DefaultP0);

        string configDir = Path.Combine(_tempDir, "cfg");
        string auditDir = Path.Combine(_tempDir, "audit");
        Directory.CreateDirectory(configDir);
        await File.WriteAllBytesAsync(
            Path.Combine(configDir, AtomicFileConfigStore.ActiveConfigFileName),
            JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

        using var auditSink = new JsonlAuditSink(auditDir, new LoggingConfig(), clock);
        using var store = new AtomicFileConfigStore(configDir, new ConfigValidator(), clock: clock, auditSink: auditSink, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);

        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var policy = new PolicyEngine(sessions, routes, clock: clock);
        policy.Publish(config, generation: 1);

        using var logStore = new StructuredLogEventStore(clock: clock);
        using var dispatcher = new ManagementCommandDispatcher(
            clock,
            store,
            new ConfigValidator(),
            policy,
            routes,
            sessions,
            new StubCertInventory(),
            logStore,
            auditSink,
            new StubDiagProbe(clock),
            new StubLifecycle(store, sessions, auditSink, logStore, clock),
            new StubCsrfIssuer(new CsrfTokenService(clock)));

        string currentSid = OperatingSystem.IsWindows()
            ? WindowsIdentity.GetCurrent().User!.Value
            : AdminSid;

        // 1. Server with Admin resolver: rejects raw > 64 KiB frame & feature-disabled operation.
        var adminResolver = new SingleRoleResolver(new AuthIdentity(currentSid, @"HOST\admin", ManagementRole.Admin, true));
        var adminOptions = new NamedPipeServerOptions
        {
            Role = TunnelRole.Gateway,
            InstanceId = instanceId,
            AdminGroup = currentSid,
            OperatorGroup = currentSid,
            PortableMode = true,
            PortableOwnerSid = currentSid,
            MaxConcurrentInstances = 2
        };

        await using (var server = new NamedPipeManagementServer(adminOptions, adminResolver, dispatcher))
        {
            await server.StartAsync();

            // Raw wire frame > 64 KiB rejected by server immediately without reading payload.
            await using (var rawClient = new NamedPipeClientStream(".", server.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
            {
                await rawClient.ConnectAsync(5000);
                byte[] oversizedPrefix = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(oversizedPrefix, (uint)(NamedPipeConstants.MaxRequestBytes + 1));
                await rawClient.WriteAsync(oversizedPrefix);
                await rawClient.FlushAsync();

                PipeFrameReadResult frame = await NamedPipeFraming.ReadFrameAsync(
                    rawClient,
                    NamedPipeConstants.MinRequestBytes,
                    NamedPipeConstants.MaxResponseBytes,
                    CancellationToken.None);
                Assert.True(frame.IsSuccess);
                NamedPipeResponseDto? resp = NamedPipeFraming.DeserializeResponse(frame.Payload!);
                Assert.NotNull(resp);
                Assert.Equal(400, resp.Status);
                TunnelProblem? problem = resp.Body?.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
                Assert.NotNull(problem);
                Assert.Equal(ErrorCode.InvalidRequest, problem.Code);
            }

            // Client-side > 64 KiB guard also throws InvalidDataException before sending.
            var client = new NamedPipeManagementClient(TunnelRole.Gateway, instanceId);
            JsonElement hugeBody = JsonSerializer.SerializeToElement(new { pad = new string('z', NamedPipeConstants.MaxRequestBytes + 128) });
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                client.SendAsync(new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ValidateConfig, Body: hugeBody)));

            // Feature-disabled operation over pipe returns FEATURE_DISABLED.
            NamedPipeResponseDto disabledResp = await client.SendAsync(new NamedPipeRequestDto(
                NamedPipeConstants.ProtocolVersion,
                OperationIds.ExportSupport));
            TunnelProblem? disabledProblem = disabledResp.Body?.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
            Assert.NotNull(disabledProblem);
            Assert.Equal(ErrorCode.FeatureDisabled, disabledProblem.Code);
        }

        // 2. Server with Operator resolver: rejects admin operations over pipe with 403 ACCESS_DENIED.
        string opInstanceId = $"pipe-op-{Guid.NewGuid():N}"[..24];
        var operatorResolver = new SingleRoleResolver(new AuthIdentity(OperatorSid, @"DOMAIN\operator", ManagementRole.Operator, false));
        var opOptions = adminOptions with { InstanceId = opInstanceId };
        await using (var opServer = new NamedPipeManagementServer(opOptions, operatorResolver, dispatcher))
        {
            await opServer.StartAsync();
            var opClient = new NamedPipeManagementClient(TunnelRole.Gateway, opInstanceId);
            NamedPipeResponseDto deniedResp = await opClient.SendAsync(new NamedPipeRequestDto(
                NamedPipeConstants.ProtocolVersion,
                OperationIds.PutConfig));
            Assert.Equal(403, deniedResp.Status);
            TunnelProblem? deniedProblem = deniedResp.Body?.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
            Assert.NotNull(deniedProblem);
            Assert.Equal(ErrorCode.AccessDenied, deniedProblem.Code);
        }
    }

    [Fact]
    public async Task SecretRedaction_LogsAuditAndSupportBundleZip_ContainZeroSecretsOrSqlPayloads()
    {
        Directory.CreateDirectory(_tempDir);
        string logDir = Path.Combine(_tempDir, "logs");
        string auditDir = Path.Combine(_tempDir, "audit");
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 20, 0, 0, TimeSpan.Zero));

        string[] forbiddenSecrets =
        [
            "SuperSecretSqlPassword!2026",
            "MySecretProdDatabase",
            "MIIEowIBAAKCAQEAPrivateKeyLeak999",
            "jwtPayloadSecretPart12345",
            "csrf-secret-leak-token-777",
            "credit_card_ssn_column",
            "dbo.SensitivePayroll",
            "0x1201002F0000010000001A00060100200001"
        ];

        var leakyLogs = new[]
        {
            new LogEventRecord(
                clock.UtcNow,
                "EVT-LEAK-1",
                LogSeverity.Error,
                "Server=sql-prod.internal;Database=MySecretProdDatabase;User Id=sa;Password=SuperSecretSqlPassword!2026;Encrypt=True",
                "sql-a",
                Guid.NewGuid(),
                ErrorCode.TargetRefused),
            new LogEventRecord(
                clock.UtcNow.AddSeconds(1),
                "EVT-LEAK-2",
                LogSeverity.Warning,
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAPrivateKeyLeak999\n-----END RSA PRIVATE KEY-----",
                "sql-a",
                Guid.NewGuid(),
                ErrorCode.TlsValidationFailed),
            new LogEventRecord(
                clock.UtcNow.AddSeconds(2),
                "EVT-LEAK-3",
                LogSeverity.Warning,
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.jwtPayloadSecretPart12345.sigPart; X-CSRF-Token: csrf-secret-leak-token-777",
                null,
                Guid.NewGuid(),
                ErrorCode.AccessDenied),
            new LogEventRecord(
                clock.UtcNow.AddSeconds(3),
                "EVT-LEAK-4",
                LogSeverity.Error,
                "SELECT credit_card_ssn_column FROM dbo.SensitivePayroll WHERE id = 1; tds=0x1201002F0000010000001A00060100200001",
                "sql-a",
                Guid.NewGuid(),
                ErrorCode.ProtocolInvalid)
        };

        using var logStore = new StructuredLogEventStore(
            new StructuredLogEventStoreOptions { LogDirectory = logDir },
            clock);
        foreach (LogEventRecord rec in leakyLogs)
        {
            logStore.Record(rec);
        }

        using var auditSink = new JsonlAuditSink(auditDir, new LoggingConfig(), clock);
        await auditSink.WriteAsync(
            new AuditEvent(
                Guid.NewGuid(),
                Guid.NewGuid(),
                clock.UtcNow,
                AdminSid,
                AuditActions.ConfigCommitted,
                "route:sql-a",
                "completed",
                1,
                null,
                "Password=SuperSecretSqlPassword!2026; X-CSRF-Token: csrf-secret-leak-token-777; SELECT credit_card_ssn_column FROM dbo.SensitivePayroll"),
            CancellationToken.None);

        // 1. Scan all diagnostic JSONL files on disk.
        foreach (string file in Directory.GetFiles(logDir, "*.jsonl"))
        {
            string text = await File.ReadAllTextAsync(file);
            AssertContainsNoSecrets(text, forbiddenSecrets, file);
        }

        // 2. Scan all audit JSONL files on disk.
        foreach (string file in Directory.GetFiles(auditDir, "*.jsonl"))
        {
            string text = await File.ReadAllTextAsync(file);
            AssertContainsNoSecrets(text, forbiddenSecrets, file);
        }

        // 3. Export Support Bundle ZIP and scan every entry + verify manifest SHA-256 checksums.
        var features = new FeaturesConfig(SupportBundle: true, AuditExport: true);
        var status = new StatusSnapshot(
            TunnelRole.Gateway,
            "2.0.0-test",
            "gw-sec-fault",
            1,
            ServiceState.Running,
            ReadinessState.Ready,
            true,
            true,
            true,
            clock.UtcNow.AddHours(-1),
            clock.UtcNow,
            0,
            0,
            0,
            0,
            features,
            true);
        var summary = new ConfigSummarySnapshot(
            TunnelRole.Gateway,
            1,
            features,
            [new RouteRuntimeStatus("sql-a", "SQL A Password=SuperSecretSqlPassword!2026", RouteEnvironment.Prod, true, ListenerState.Bound, ReachabilityState.Reachable, clock.UtcNow, 0, null, null, false, null)]);

        byte[] supportZip = await logStore.ExportSupportBundleAsync(status, summary, SupportBundleExporter.DefaultMaxBytes, CancellationToken.None);
        ScanZipEntriesForSecretsAndVerifyHashes(supportZip, forbiddenSecrets, verifySupportManifest: true);

        // 4. Export Audit ZIP and scan every entry.
        byte[] auditZip = await auditSink.ExportAuditBundleAsync(JsonlAuditSink.MaxExportBundleBytes, AdminSid, Guid.NewGuid());
        ScanZipEntriesForSecretsAndVerifyHashes(auditZip, forbiddenSecrets, verifySupportManifest: false);
    }

    private static void AssertContainsNoSecrets(string text, string[] secrets, string source)
    {
        foreach (string secret in secrets)
        {
            Assert.False(text.Contains(secret, StringComparison.Ordinal), $"Secret '{secret}' leaked in '{source}'.");
        }
    }

    private static void ScanZipEntriesForSecretsAndVerifyHashes(byte[] zipBytes, string[] secrets, bool verifySupportManifest)
    {
        using var ms = new MemoryStream(zipBytes);
        using var archive = new ZipArchive(ms, ZipArchiveMode.Read);
        Assert.NotEmpty(archive.Entries);

        var entryBytesMap = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            using var entryMs = new MemoryStream();
            using Stream s = entry.Open();
            s.CopyTo(entryMs);
            byte[] bytes = entryMs.ToArray();
            entryBytesMap[entry.FullName] = bytes;

            string text = Encoding.UTF8.GetString(bytes);
            AssertContainsNoSecrets(text, secrets, entry.FullName);
        }

        if (verifySupportManifest)
        {
            Assert.True(entryBytesMap.TryGetValue("manifest.json", out byte[]? manifestBytes));
            using JsonDocument doc = JsonDocument.Parse(manifestBytes!);
            foreach (JsonElement fileEl in doc.RootElement.GetProperty("files").EnumerateArray())
            {
                string path = fileEl.GetProperty("path").GetString()!;
                string expectedSha = fileEl.GetProperty("sha256").GetString()!;
                byte[] actualBytes = entryBytesMap[path];
                Assert.Equal(expectedSha, Convert.ToHexStringLower(SHA256.HashData(actualBytes)));
            }
        }
    }

    private static HttpRequestMessage CreateAuthRequest(
        HttpMethod method,
        string path,
        string sid,
        string role,
        int port,
        string? csrfToken = null,
        string? jsonBody = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add(FaultHeaderAuthHandler.SidHeader, sid);
        req.Headers.Add(FaultHeaderAuthHandler.RoleHeader, role);
        req.Headers.Host = $"127.0.0.1:{port}";
        if (method != HttpMethod.Get && method != HttpMethod.Head)
        {
            req.Headers.Add("Origin", $"http://127.0.0.1:{port}");
        }

        if (!string.IsNullOrEmpty(csrfToken))
        {
            req.Headers.Add("X-CSRF-Token", csrfToken);
        }

        if (jsonBody is not null)
        {
            req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        }

        return req;
    }

    private static DefaultHttpContext CreateMiddlewareContext(
        string method,
        string host,
        string origin,
        string actorSid,
        string csrfToken)
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Method = method;
        ctx.Request.Path = "/api/v1/config/validate";
        ctx.Connection.RemoteIpAddress = IPAddress.Loopback;
        ctx.Request.Headers.Host = host;
        ctx.Request.Headers.Origin = origin;
        ctx.Request.Headers[ManagementSecurityMiddleware.CsrfHeaderName] = csrfToken;
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, actorSid), new Claim(ClaimTypes.Name, $@"DOMAIN\{actorSid}")],
            "Negotiate"));
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<TunnelProblem> AssertProblemAsync(
        HttpResponseMessage resp,
        HttpStatusCode expectedStatus,
        ErrorCode expectedCode)
    {
        Assert.Equal(expectedStatus, resp.StatusCode);
        AssertNoCorsAndSecurityHeaders(resp);
        string body = await resp.Content.ReadAsStringAsync();
        TunnelProblem? problem = JsonSerializer.Deserialize<TunnelProblem>(body, TunnelJsonOptions.Default);
        Assert.NotNull(problem);
        Assert.Equal(expectedCode, problem.Code);
        return problem;
    }

    private static void AssertNoCorsAndSecurityHeaders(HttpResponseMessage resp)
    {
        Assert.DoesNotContain(resp.Headers, h => h.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("no-store", resp.Headers.CacheControl?.ToString());
        Assert.Equal("nosniff", resp.Headers.GetValues("X-Content-Type-Options").First());
        Assert.Equal("no-referrer", resp.Headers.GetValues("Referrer-Policy").First());
        Assert.Equal("DENY", resp.Headers.GetValues("X-Frame-Options").First());
        Assert.Contains("frame-ancestors 'none'", resp.Headers.GetValues("Content-Security-Policy").First());
    }

    private sealed class FaultHeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        public const string SchemeName = "FaultTestHeader";
        public const string SidHeader = "X-Test-Sid";
        public const string RoleHeader = "X-Test-Role";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue(SidHeader, out var sidValues) || string.IsNullOrWhiteSpace(sidValues.ToString()))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            string sid = sidValues.ToString();
            string role = Request.Headers.TryGetValue(RoleHeader, out var roleValues) ? roleValues.ToString() : string.Empty;
            var claims = new List<Claim>
            {
                new(ClaimTypes.PrimarySid, sid),
                new(ClaimTypes.Name, $@"DOMAIN\{sid}")
            };
            if (!string.IsNullOrWhiteSpace(role))
            {
                claims.Add(new Claim(ClaimTypes.Role, role));
            }

            var ticket = new AuthenticationTicket(new ClaimsPrincipal(new ClaimsIdentity(claims, SchemeName)), SchemeName);
            return Task.FromResult(AuthenticateResult.Success(ticket));
        }
    }

    private sealed class FixedMapRoleResolver : IWindowsRoleResolver
    {
        public RoleResolutionResult Resolve(ClaimsPrincipal? principal)
        {
            string? sid = principal?.FindFirstValue(ClaimTypes.PrimarySid);
            return sid switch
            {
                AdminSid => new RoleResolutionResult(ResolvedManagementRole.Admin, new AuthIdentity(AdminSid, @"DOMAIN\admin", ManagementRole.Admin, false)),
                OperatorSid => new RoleResolutionResult(ResolvedManagementRole.Operator, new AuthIdentity(OperatorSid, @"DOMAIN\operator", ManagementRole.Operator, false)),
                _ => RoleResolutionResult.Denied
            };
        }

        public RoleResolutionResult ResolveCurrentWindowsIdentity() => RoleResolutionResult.Denied;
    }

    private sealed class SingleRoleResolver(AuthIdentity identity) : IWindowsRoleResolver
    {
        public RoleResolutionResult Resolve(ClaimsPrincipal? principal) =>
            new(identity.Role == ManagementRole.Admin ? ResolvedManagementRole.Admin : ResolvedManagementRole.Operator, identity);

        public RoleResolutionResult ResolveCurrentWindowsIdentity() =>
            new(identity.Role == ManagementRole.Admin ? ResolvedManagementRole.Admin : ResolvedManagementRole.Operator, identity);
    }

    private sealed class StubCertInventory : ICertificateInventory
    {
        public Task<PagedResult<CertificateMetadata>> ListCertificatesAsync(bool includeEligibleLocal, int limit = 50, string? cursor = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<CertificateMetadata>([], null));

        public Task<CertificateMetadata?> FindByFingerprintAsync(CertificateStoreLocation store, string fingerprintSha256, CancellationToken cancellationToken = default) =>
            Task.FromResult<CertificateMetadata?>(null);
    }

    private sealed class StubDiagProbe(FakeClock clock) : IDiagnosticProbe
    {
        public Task<DiagnosticResult> ProbeRouteAsync(string routeId, Guid correlationId, CancellationToken cancellationToken) =>
            Task.FromResult(new DiagnosticResult(correlationId, routeId, clock.UtcNow, []));
    }

    private sealed class StubCsrfIssuer(CsrfTokenService inner) : ICsrfTokenIssuer
    {
        public string IssueToken(AuthIdentity caller) => inner.IssueToken(caller.ActorSid);
        public bool ValidateToken(AuthIdentity caller, string? token) => inner.ValidateToken(token, caller.ActorSid).IsValid;
    }

    private sealed class StubLifecycle(
        AtomicFileConfigStore store,
        SessionRegistry sessions,
        JsonlAuditSink audit,
        StructuredLogEventStore logs,
        FakeClock clock) : IServiceLifecycleController
    {
        public ServiceState State => ServiceState.Running;
        public ReadinessState Readiness => ReadinessState.Ready;
        public DateTimeOffset StartedAtUtc { get; } = clock.UtcNow.AddMinutes(-5);
        public bool IsDataPlaneActive => true;
        public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public StatusSnapshot GetStatus() => new(
            TunnelRole.Gateway,
            "2.0.0-test",
            store.Current!.InstanceId,
            store.CurrentRevision,
            State,
            Readiness,
            true,
            audit.IsHealthy,
            logs.IsHealthy,
            clock.UtcNow.AddMinutes(-5),
            clock.UtcNow,
            sessions.ActiveCount,
            sessions.PendingCount,
            sessions.TotalBytesUp,
            sessions.TotalBytesDown,
            store.Current.Features,
            audit.IsHealthy);
    }

    private sealed class HttpHostFixture : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly AtomicFileConfigStore _store;
        private readonly JsonlAuditSink _audit;
        private readonly StructuredLogEventStore _logs;
        private readonly int _port;

        private HttpHostFixture(
            WebApplication app,
            HttpClient client,
            AtomicFileConfigStore store,
            JsonlAuditSink audit,
            StructuredLogEventStore logs,
            int port)
        {
            _app = app;
            Client = client;
            _store = store;
            _audit = audit;
            _logs = logs;
            _port = port;
        }

        public HttpClient Client { get; }

        public static async Task<HttpHostFixture> StartAsync(string rootDir, int port, FakeClock clock, FeaturesConfig features)
        {
            string cfgDir = Path.Combine(rootDir, "http-cfg");
            string auditDir = Path.Combine(rootDir, "http-audit");
            Directory.CreateDirectory(cfgDir);

            string fp = new('A', 64);
            GatewayConfig cfg = SecurityFaultHelpers.CreateGatewayConfig(
                fp,
                fp,
                [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal.example", 1433, ["10.20.1.0/24"], true, false)],
                [new IdentityConfig("id-a", true, [fp], ["sql-a"])],
                features: features,
                mgmtPort: port);

            await File.WriteAllBytesAsync(
                Path.Combine(cfgDir, AtomicFileConfigStore.ActiveConfigFileName),
                JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(cfg, TunnelJsonOptions.Indented));

            var validator = new ConfigValidator();
            var audit = new JsonlAuditSink(auditDir, new LoggingConfig(), clock);
            var store = new AtomicFileConfigStore(cfgDir, validator, clock: clock, auditSink: audit, expectedRole: TunnelRole.Gateway);
            await store.LoadInitialAsync(CancellationToken.None);

            var routes = new RouteRegistry(clock);
            var sessions = new SessionRegistry(100, 20, 20, clock, routes);
            var policy = new PolicyEngine(sessions, routes, clock: clock);
            policy.Publish(cfg, generation: 1);

            var logs = new StructuredLogEventStore(clock: clock);
            var certs = new StubCertInventory();
            var probe = new StubDiagProbe(clock);
            var lifecycle = new StubLifecycle(store, sessions, audit, logs, clock);

            var hostOptions = new ManagementHostOptions
            {
                ManagementConfig = cfg.Management,
                Role = TunnelRole.Gateway,
                InstanceId = cfg.InstanceId,
                UseTestServer = false,
                EnableNegotiateAuthentication = false,
                ConfigureAdditionalServices = services =>
                {
                    services.AddAuthentication(FaultHeaderAuthHandler.SchemeName)
                        .AddScheme<AuthenticationSchemeOptions, FaultHeaderAuthHandler>(FaultHeaderAuthHandler.SchemeName, _ => { });
                    services.AddSingleton<IClock>(clock);
                    services.AddSingleton<IConfigStore>(store);
                    services.AddSingleton<IConfigValidator>(validator);
                    services.AddSingleton<IPolicyStore>(policy);
                    services.AddSingleton<IRouteRegistry>(routes);
                    services.AddSingleton<ISessionRegistry>(sessions);
                    services.AddSingleton<ICertificateInventory>(certs);
                    services.AddSingleton<ILogEventStore>(logs);
                    services.AddSingleton<IAuditSink>(audit);
                    services.AddSingleton<IDiagnosticProbe>(probe);
                    services.AddSingleton<IServiceLifecycleController>(lifecycle);
                }
            };

            WebApplication app = ManagementHttpHost.Build(hostOptions);
            await app.StartAsync();

            var client = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
            return new HttpHostFixture(app, client, store, audit, logs, port);
        }

        public async Task<string> FetchCsrfAsync(string sid, string role)
        {
            using var req = CreateAuthRequest(HttpMethod.Get, "/api/v1/csrf", sid, role, _port);
            using HttpResponseMessage resp = await Client.SendAsync(req);
            resp.EnsureSuccessStatusCode();
            using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            return doc.RootElement.GetProperty("token").GetString()!;
        }

        public async ValueTask DisposeAsync()
        {
            Client.Dispose();
            await _app.StopAsync();
            await _app.DisposeAsync();
            _store.Dispose();
            _audit.Dispose();
            _logs.Dispose();
        }
    }
}
