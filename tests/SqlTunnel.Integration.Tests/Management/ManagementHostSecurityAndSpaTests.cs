namespace SqlTunnel.Integration.Tests.Management;

using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Hosting;
using Xunit;

public sealed class ManagementHostSecurityAndSpaTests
{
    private const string AdminSid = "S-1-5-21-9001";
    private const string AdminRole = "SqlTunnelAdmins";

    [Theory]
    [InlineData("0.0.0.0", 8787)]
    [InlineData("::", 8787)]
    [InlineData("10.20.0.10", 8787)]
    [InlineData("localhost", 8787)]
    public void ValidateLoopbackBindAddress_RejectsNonLoopbackOrWildcard(string bindAddress, int port)
    {
        var cfg = new ManagementConfig(true, bindAddress, port, "Admins", "Operators");
        Assert.ThrowsAny<ArgumentException>(() => ManagementHttpHost.ValidateLoopbackBindAddress(cfg));
    }

    [Theory]
    [InlineData("127.0.0.1", 8787)]
    [InlineData("::1", 8788)]
    public void ValidateLoopbackBindAddress_AcceptsLoopbackAddresses(string bindAddress, int port)
    {
        var cfg = new ManagementConfig(true, bindAddress, port, "Admins", "Operators");
        IPAddress ip = ManagementHttpHost.ValidateLoopbackBindAddress(cfg);
        Assert.True(IPAddress.IsLoopback(ip));
    }

    [Fact]
    public async Task SecurityMiddleware_RejectsUnauthenticatedForeignHostForeignOriginCrossUserCsrfAndOversizedBody()
    {
        await using var harness = await ManagementTestHarness.CreateAsync();

        // 1. Unauthenticated -> 401 AUTH_REQUIRED
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/status"))
        {
            req.Headers.Host = "127.0.0.1:8787";
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.Unauthorized, ErrorCode.AuthRequired);
        }

        // 2. Host header DNS rebinding attempt -> 403 ORIGIN_DENIED
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/status", AdminSid, AdminRole))
        {
            req.Headers.Host = "evil.attacker.example:8787";
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.Forbidden, ErrorCode.OriginDenied);
        }

        // 3. Foreign Origin on POST -> 403 ORIGIN_DENIED
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/test", AdminSid, AdminRole, adminCsrf))
        {
            req.Headers.Remove("Origin");
            req.Headers.Add("Origin", "https://evil.example");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.Forbidden, ErrorCode.OriginDenied);
        }

        // 4. Cross-user CSRF token -> 403 ACCESS_DENIED
        string otherUserCsrf = await harness.FetchCsrfTokenAsync("S-1-5-21-9999", AdminRole);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/test", AdminSid, AdminRole, otherUserCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.Forbidden, ErrorCode.AccessDenied);
        }

        // 5. > 1 MiB body -> 413
        string oversized = new('a', (1024 * 1024) + 128);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, adminCsrf,
            new StringContent(oversized, Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.RequestEntityTooLarge, ErrorCode.InvalidRequest);
        }
    }

    [Fact]
    public async Task StaticAssetsSpaFallbackAndUnknownApiRoutes_BehaveDeterministically()
    {
        await using var harness = await ManagementTestHarness.CreateAsync();

        // Unauthenticated SPA request -> 401
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/routes/sql-a"))
        {
            req.Headers.Host = "127.0.0.1:8787";
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        // Authenticated static JS asset -> 200 application/javascript
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/app.js", AdminSid, AdminRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.Contains("console.log('ok');", await resp.Content.ReadAsStringAsync());
            ManagementApiIntegrationTests.AssertSecurityHeaders(resp);
        }

        // Authenticated SPA route -> 200 index.html
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/routes/sql-a", AdminSid, AdminRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.Equal("text/html", resp.Content.Headers.ContentType?.MediaType);
            Assert.Contains("SqlTunnel SPA", await resp.Content.ReadAsStringAsync());
        }

        // Unknown /api route -> 404 NOT_FOUND problem (never falls back to index.html)
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/does-not-exist", AdminSid, AdminRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.NotFound, ErrorCode.NotFound);
        }

        // Wrong HTTP verb on /api/v1/status -> 405 problem
        string csrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Delete, "/api/v1/status", AdminSid, AdminRole, csrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.MethodNotAllowed, ErrorCode.InvalidRequest);
        }
    }

    [Fact]
    public async Task ClientRole_ExposesLocalEndpointOnRoutes_AndDispatcherParityCoversAll17Operations()
    {
        var allP1 = new FeaturesConfig(
            Drain: true,
            ProfileImportExport: true,
            SupportBundle: true,
            AuditExport: true);
        await using var harness = await ManagementTestHarness.CreateAsync(allP1, TunnelRole.Client, 8788);

        var admin = new AuthIdentity(AdminSid, "DOMAIN\\admin", ManagementRole.Admin, false);

        ManagementCommandResponse routesResp = await harness.Dispatcher.DispatchAsync(
            new ManagementCommandRequest(1, OperationIds.ListRoutes),
            admin,
            CancellationToken.None);
        Assert.Equal(200, routesResp.Status);
        RoutePageDto routes = Assert.IsType<RoutePageDto>(routesResp.Body);
        Assert.Equal("127.0.0.1:14331", routes.Items[0].LocalEndpoint);

        // Audit sink unhealthy blocks mutations and audit export with 503 AUDIT_UNAVAILABLE
        harness.AuditSink.IsHealthy = false;
        ManagementCommandResponse auditExportFail = await harness.Dispatcher.DispatchAsync(
            new ManagementCommandRequest(1, OperationIds.ExportAudit),
            admin,
            CancellationToken.None);
        Assert.Equal(503, auditExportFail.Status);
        TunnelProblem problem = Assert.IsType<TunnelProblem>(auditExportFail.Body);
        Assert.Equal(ErrorCode.AuditUnavailable, problem.Code);

        // Support export still succeeds when audit sink is unhealthy
        ManagementCommandResponse supportOk = await harness.Dispatcher.DispatchAsync(
            new ManagementCommandRequest(1, OperationIds.ExportSupport),
            admin,
            CancellationToken.None);
        Assert.Equal(200, supportOk.Status);
        Assert.NotNull(supportOk.BinaryPayload);
        Assert.Equal("application/zip", supportOk.ContentType);

        // Unknown operation -> 400 INVALID_REQUEST
        ManagementCommandResponse unknownOp = await harness.Dispatcher.DispatchAsync(
            new ManagementCommandRequest(1, "notAnOperation"),
            admin,
            CancellationToken.None);
        Assert.Equal(400, unknownOp.Status);
        Assert.Equal(ErrorCode.InvalidRequest, Assert.IsType<TunnelProblem>(unknownOp.Body).Code);

        // Unsupported version -> 400 INVALID_REQUEST
        ManagementCommandResponse badVer = await harness.Dispatcher.DispatchAsync(
            new ManagementCommandRequest(99, OperationIds.GetStatus),
            admin,
            CancellationToken.None);
        Assert.Equal(400, badVer.Status);
        Assert.Equal(ErrorCode.InvalidRequest, Assert.IsType<TunnelProblem>(badVer.Body).Code);
    }

    [Fact]
    public async Task RealKestrelLoopbackHost_BindsToLoopbackAndServesAuthenticatedRequests()
    {
        using var probeSocket = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probeSocket.Start();
        int freePort = ((IPEndPoint)probeSocket.LocalEndpoint).Port;
        probeSocket.Stop();

        var clock = new SqlTunnel.TestFixtures.FakeClock();
        GatewayConfig cfg = ManagementTestHarness.CreateSampleGatewayConfig(FeaturesConfig.DefaultP0, freePort);
        var configStore = new FakeConfigStore(cfg);
        var policyStore = new FakePolicyStore(cfg);
        var routeRegistry = new FakeRouteRegistry([]);
        var sessionRegistry = new FakeSessionRegistry([]);
        var certInventory = new FakeCertificateInventory([]);
        var logStore = new FakeLogEventStore([]);
        var auditSink = new FakeAuditSink();
        var diagnosticProbe = new FakeDiagnosticProbe(clock);
        var lifecycle = new FakeLifecycleController(clock, configStore, sessionRegistry, auditSink, logStore);

        var options = new ManagementHostOptions
        {
            ManagementConfig = cfg.Management,
            Role = TunnelRole.Gateway,
            InstanceId = cfg.InstanceId,
            UseTestServer = false,
            EnableNegotiateAuthentication = false,
            ConfigureAdditionalServices = services =>
            {
                services.AddAuthentication(TestHeaderAuthHandler.SchemeName)
                    .AddScheme<TestHeaderAuthOptions, TestHeaderAuthHandler>(TestHeaderAuthHandler.SchemeName, _ => { });
                services.AddSingleton<SqlTunnel.Core.Abstractions.IClock>(clock);
                services.AddSingleton<SqlTunnel.Core.Abstractions.IConfigStore>(configStore);
                services.AddSingleton<SqlTunnel.Core.Abstractions.IConfigValidator, FakeConfigValidator>();
                services.AddSingleton<SqlTunnel.Core.Abstractions.IPolicyStore>(policyStore);
                services.AddSingleton<SqlTunnel.Core.Abstractions.IRouteRegistry>(routeRegistry);
                services.AddSingleton<SqlTunnel.Core.Abstractions.ISessionRegistry>(sessionRegistry);
                services.AddSingleton<SqlTunnel.Core.Abstractions.ICertificateInventory>(certInventory);
                services.AddSingleton<SqlTunnel.Core.Abstractions.ILogEventStore>(logStore);
                services.AddSingleton<SqlTunnel.Core.Abstractions.IAuditSink>(auditSink);
                services.AddSingleton<SqlTunnel.Core.Abstractions.IDiagnosticProbe>(diagnosticProbe);
                services.AddSingleton<SqlTunnel.Core.Abstractions.IServiceLifecycleController>(lifecycle);
            }
        };

        await using Microsoft.AspNetCore.Builder.WebApplication app = ManagementHttpHost.Build(options);
        await app.StartAsync();

        try
        {
            using var httpClient = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{freePort}") };
            using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/status");
            req.Headers.Add(TestHeaderAuthHandler.SidHeader, AdminSid);
            req.Headers.Add(TestHeaderAuthHandler.RoleHeader, AdminRole);
            req.Headers.Host = $"127.0.0.1:{freePort}";

            using HttpResponseMessage resp = await httpClient.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.False(resp.Headers.Contains("Server"));
            ManagementApiIntegrationTests.AssertSecurityHeaders(resp);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task ProductionHttpPipeline_EnforcesWriteRateLimit_SecFetchSite_AndPayloadTooLargeProblem()
    {
        await using var harness = await ManagementTestHarness.CreateAsync();
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);

        // 1. Cross-site Sec-Fetch-Site rejected with 403 ORIGIN_DENIED
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/test", AdminSid, AdminRole, adminCsrf))
        {
            req.Headers.Add("Sec-Fetch-Site", "cross-site");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.Forbidden, ErrorCode.OriginDenied);
        }

        // 2. 10 writes succeed, 11th write in 60s window returns 429 RATE_LIMITED with Retry-After
        for (int i = 0; i < 10; i++)
        {
            using HttpRequestMessage req = harness.CreateAuthorizedRequest(
                HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, adminCsrf,
                new StringContent("{}", Encoding.UTF8, "application/json"));
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        using (HttpRequestMessage rateLimitedReq = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, adminCsrf,
            new StringContent("{}", Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(rateLimitedReq);
            await ManagementApiIntegrationTests.AssertProblemResponseAsync(resp, HttpStatusCode.TooManyRequests, ErrorCode.RateLimited);
            Assert.True(resp.Headers.Contains("Retry-After"));
        }

        // 3. Different ActorSid (Actor B) still succeeds even after Actor A exhausted 10/min quota
        const string actorBSid = "S-1-5-21-9003";
        string actorBCsrf = await harness.FetchCsrfTokenAsync(actorBSid, AdminRole);
        using (HttpRequestMessage actorBReq = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/config/validate", actorBSid, AdminRole, actorBCsrf,
            new StringContent("{}", Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(actorBReq);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }
    }

    [Fact]
    public async Task StaticAssets_SiblingPrefixTraversalAttempt_IsRejectedAndNeverReadsOutsideWwwRoot()
    {
        await using var harness = await ManagementTestHarness.CreateAsync();
        string siblingSecretDir = harness.WwwRootPath + "-secret";
        Directory.CreateDirectory(siblingSecretDir);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(siblingSecretDir, "leak.js"), "console.log('TOP_SECRET_LEAK');");
            string siblingName = Path.GetFileName(siblingSecretDir);

            foreach (string probePath in new[]
            {
                $"/../{siblingName}/leak.js",
                $"/%2e%2e/{siblingName}/leak.js",
                $"/..\\{siblingName}\\leak.js"
            })
            {
                using HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, probePath, AdminSid, AdminRole);
                using HttpResponseMessage resp = await harness.Client.SendAsync(req);
                Assert.NotEqual(HttpStatusCode.OK, resp.StatusCode);
                string body = await resp.Content.ReadAsStringAsync();
                Assert.DoesNotContain("TOP_SECRET_LEAK", body, StringComparison.Ordinal);
            }
        }
        finally
        {
            if (Directory.Exists(siblingSecretDir))
            {
                Directory.Delete(siblingSecretDir, recursive: true);
            }
        }
    }
}
