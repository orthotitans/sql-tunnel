namespace SqlTunnel.Integration.Tests.Management;

using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Contracts;
using Xunit;

public sealed class ManagementApiIntegrationTests
{
    private const string AdminSid = "S-1-5-21-9001";
    private const string OperatorSid = "S-1-5-21-9002";
    private const string AdminRole = "SqlTunnelAdmins";
    private const string OperatorRole = "SqlTunnelOperators";

    [Fact]
    public async Task Operator_CanReadStatusCsrfSummaryRoutesSessionsCertsLogs_WithoutSecrets()
    {
        await using var harness = await ManagementTestHarness.CreateAsync();

        // 1. getStatus
        using HttpRequestMessage statusReq = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/status", OperatorSid, OperatorRole);
        using HttpResponseMessage statusResp = await harness.Client.SendAsync(statusReq);
        Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
        AssertSecurityHeaders(statusResp);
        StatusDto? status = JsonSerializer.Deserialize<StatusDto>(await statusResp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
        Assert.NotNull(status);
        Assert.Equal(TunnelRole.Gateway, status.Role);
        Assert.Equal(1, status.Revision);
        Assert.Equal(ServiceState.Running, status.ServiceState);
        Assert.Equal(2, status.ActiveSessions);
        Assert.Equal(1, status.PendingSessions);

        // 2. getCsrf
        string csrfToken = await harness.FetchCsrfTokenAsync(OperatorSid, OperatorRole);
        Assert.InRange(csrfToken.Length, 16, 512);

        // 3. getConfigSummary
        using HttpRequestMessage summaryReq = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/config/summary", OperatorSid, OperatorRole);
        using HttpResponseMessage summaryResp = await harness.Client.SendAsync(summaryReq);
        Assert.Equal(HttpStatusCode.OK, summaryResp.StatusCode);
        ConfigSummaryDto? summary = JsonSerializer.Deserialize<ConfigSummaryDto>(await summaryResp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
        Assert.NotNull(summary);
        Assert.Equal(3, summary.Routes.Count);
        Assert.Equal(["sql-a", "sql-b", "sql-disabled"], summary.Routes.Select(r => r.Id).ToArray());
        Assert.All(summary.Routes, r => Assert.Null(r.LocalEndpoint));

        // 4. listRoutes
        using HttpRequestMessage routesReq = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/routes?limit=2", OperatorSid, OperatorRole);
        using HttpResponseMessage routesResp = await harness.Client.SendAsync(routesReq);
        Assert.Equal(HttpStatusCode.OK, routesResp.StatusCode);
        RoutePageDto? routePage1 = JsonSerializer.Deserialize<RoutePageDto>(await routesResp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
        Assert.NotNull(routePage1);
        Assert.Equal(2, routePage1.Items.Count);
        Assert.NotNull(routePage1.NextCursor);

        // 5. listSessions (ordered startedAt asc then id asc)
        using HttpRequestMessage sessionsReq = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/sessions", OperatorSid, OperatorRole);
        using HttpResponseMessage sessionsResp = await harness.Client.SendAsync(sessionsReq);
        Assert.Equal(HttpStatusCode.OK, sessionsResp.StatusCode);
        SessionPageDto? sessionPage = JsonSerializer.Deserialize<SessionPageDto>(await sessionsResp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
        Assert.NotNull(sessionPage);
        Assert.Equal(3, sessionPage.Items.Count);
        Assert.Equal(Guid.Parse("11111111-1111-1111-1111-111111111111"), sessionPage.Items[0].Id);
        Assert.Equal(Guid.Parse("22222222-2222-2222-2222-222222222222"), sessionPage.Items[1].Id);
        Assert.Equal(Guid.Parse("33333333-3333-3333-3333-333333333333"), sessionPage.Items[2].Id);

        // 6. listCertificates (operator sees configured only)
        using HttpRequestMessage certsReq = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/certificates", OperatorSid, OperatorRole);
        using HttpResponseMessage certsResp = await harness.Client.SendAsync(certsReq);
        Assert.Equal(HttpStatusCode.OK, certsResp.StatusCode);
        CertificatePageDto? certPage = JsonSerializer.Deserialize<CertificatePageDto>(await certsResp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
        Assert.NotNull(certPage);
        Assert.Single(certPage.Items);
        Assert.Equal(new string('A', 64), certPage.Items[0].FingerprintSha256);

        // 7. listLogs (ordered timestamp desc then seq desc)
        using HttpRequestMessage logsReq = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/logs", OperatorSid, OperatorRole);
        using HttpResponseMessage logsResp = await harness.Client.SendAsync(logsReq);
        Assert.Equal(HttpStatusCode.OK, logsResp.StatusCode);
        LogPageDto? logPage = JsonSerializer.Deserialize<LogPageDto>(await logsResp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
        Assert.NotNull(logPage);
        Assert.Equal(4, logPage.Items.Count);
        Assert.Equal("EVT-004", logPage.Items[0].EventId);
        Assert.Equal("EVT-001", logPage.Items[^1].EventId);
    }

    [Fact]
    public async Task Operator_IsDenied_AllAdminOperations_WithRfc9457Problem()
    {
        var p1Enabled = new FeaturesConfig(
            Drain: true,
            ProfileImportExport: true,
            SupportBundle: true,
            AuditExport: true);
        await using var harness = await ManagementTestHarness.CreateAsync(p1Enabled);
        string opCsrf = await harness.FetchCsrfTokenAsync(OperatorSid, OperatorRole);
        string candidateJson = JsonSerializer.Serialize<TunnelConfig>(
            ManagementTestHarness.CreateSampleGatewayConfig(p1Enabled),
            TunnelJsonOptions.Default);

        (HttpMethod Method, string Path, string? Body)[] adminCalls =
        [
            (HttpMethod.Get, "/api/v1/config", null),
            (HttpMethod.Put, "/api/v1/config", candidateJson),
            (HttpMethod.Post, "/api/v1/config/validate", candidateJson),
            (HttpMethod.Post, "/api/v1/routes/sql-a/drain?seconds=30", null),
            (HttpMethod.Post, "/api/v1/sessions/11111111-1111-1111-1111-111111111111/terminate", null),
            (HttpMethod.Post, "/api/v1/profiles/import-preview", candidateJson),
            (HttpMethod.Get, "/api/v1/profiles/export", null),
            (HttpMethod.Post, "/api/v1/audit/export", null)
        ];

        foreach ((HttpMethod method, string path, string? body) in adminCalls)
        {
            HttpContent? content = body is null ? null : new StringContent(body, Encoding.UTF8, "application/json");
            using HttpRequestMessage req = harness.CreateAuthorizedRequest(method, path, OperatorSid, OperatorRole, opCsrf, content);
            if (method == HttpMethod.Put)
            {
                req.Headers.TryAddWithoutValidation("If-Match", "\"1\"");
            }

            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.Forbidden, ErrorCode.AccessDenied);
        }
    }

    [Fact]
    public async Task FeatureGatedOperations_ReturnFeatureDisabled_WhenOff()
    {
        await using var harness = await ManagementTestHarness.CreateAsync(FeaturesConfig.DefaultP0);
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);
        string candidateJson = JsonSerializer.Serialize<TunnelConfig>(
            ManagementTestHarness.CreateSampleGatewayConfig(FeaturesConfig.DefaultP0),
            TunnelJsonOptions.Default);

        (HttpMethod Method, string Path, string? Body)[] featureCalls =
        [
            (HttpMethod.Post, "/api/v1/routes/sql-a/drain?seconds=60", null),
            (HttpMethod.Post, "/api/v1/profiles/import-preview", candidateJson),
            (HttpMethod.Get, "/api/v1/profiles/export", null),
            (HttpMethod.Post, "/api/v1/support/export", null),
            (HttpMethod.Post, "/api/v1/audit/export", null)
        ];

        foreach ((HttpMethod method, string path, string? body) in featureCalls)
        {
            HttpContent? content = body is null ? null : new StringContent(body, Encoding.UTF8, "application/json");
            using HttpRequestMessage req = harness.CreateAuthorizedRequest(method, path, AdminSid, AdminRole, adminCsrf, content);
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.Conflict, ErrorCode.FeatureDisabled);
        }
    }

    [Fact]
    public async Task ConfigReadValidateAndPut_EnforceIfMatchConcurrencyAndAudit()
    {
        var features = new FeaturesConfig(ProductionProtection: true);
        await using var harness = await ManagementTestHarness.CreateAsync(features);
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);

        // GET /config returns ETag "1"
        using HttpRequestMessage getReq = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/config", AdminSid, AdminRole);
        using HttpResponseMessage getResp = await harness.Client.SendAsync(getReq);
        Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
        Assert.Equal("\"1\"", getResp.Headers.ETag?.Tag);

        GatewayConfig candidate = ManagementTestHarness.CreateSampleGatewayConfig(features) with
        {
            ProbeIntervalSeconds = 120
        };
        string validJson = JsonSerializer.Serialize<TunnelConfig>(candidate, TunnelJsonOptions.Default);

        // Missing If-Match -> 428 PRECONDITION_REQUIRED
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Put, "/api/v1/config", AdminSid, AdminRole, adminCsrf,
            new StringContent(validJson, Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, (HttpStatusCode)428, ErrorCode.PreconditionRequired);
        }

        // Malformed If-Match -> 400 INVALID_REQUEST
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Put, "/api/v1/config", AdminSid, AdminRole, adminCsrf,
            new StringContent(validJson, Encoding.UTF8, "application/json")))
        {
            req.Headers.TryAddWithoutValidation("If-Match", "1");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.BadRequest, ErrorCode.InvalidRequest);
        }

        // Stale If-Match -> 412 REVISION_MISMATCH
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Put, "/api/v1/config", AdminSid, AdminRole, adminCsrf,
            new StringContent(validJson, Encoding.UTF8, "application/json")))
        {
            req.Headers.TryAddWithoutValidation("If-Match", "\"99\"");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.PreconditionFailed, ErrorCode.RevisionMismatch);
        }

        // Unknown field -> 400 INVALID_CONFIG with fieldErrors
        string unknownFieldJson = validJson[..^1] + ",\"unexpectedKey\":true}";
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Put, "/api/v1/config", AdminSid, AdminRole, adminCsrf,
            new StringContent(unknownFieldJson, Encoding.UTF8, "application/json")))
        {
            req.Headers.TryAddWithoutValidation("If-Match", "\"1\"");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            TunnelProblem problem = await AssertProblemResponseAsync(resp, HttpStatusCode.BadRequest, ErrorCode.InvalidConfig);
            Assert.NotNull(problem.FieldErrors);
            Assert.NotEmpty(problem.FieldErrors);
        }

        // validateConfig -> 200 ImportPreview valid=false on domain error without changing revision
        GatewayConfig invalidDomain = candidate with
        {
            Routes = [candidate.Routes[0] with { Port = 99999 }]
        };
        string invalidDomainJson = JsonSerializer.Serialize<TunnelConfig>(invalidDomain, TunnelJsonOptions.Default);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, adminCsrf,
            new StringContent(invalidDomainJson, Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            ImportPreviewDto? preview = JsonSerializer.Deserialize<ImportPreviewDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(preview);
            Assert.False(preview.Valid);
            Assert.Null(preview.Candidate);
            Assert.NotEmpty(preview.FieldErrors);
            Assert.Equal(1, harness.ConfigStore.CurrentRevision);
        }

        // validateConfig -> 200 ImportPreview valid=true
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/config/validate", AdminSid, AdminRole, adminCsrf,
            new StringContent(validJson, Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            ImportPreviewDto? preview = JsonSerializer.Deserialize<ImportPreviewDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(preview);
            Assert.True(preview.Valid);
            Assert.NotNull(preview.Candidate);
            Assert.Empty(preview.FieldErrors);
        }

        // Activation conflict in store -> 409 CONFLICT
        harness.ConfigStore.NextForcedOutcome = new ConfigCommitOutcome(
            false, null, 1, ErrorCode.Conflict, "Activation conflict; existing config preserved.");
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Put, "/api/v1/config", AdminSid, AdminRole, adminCsrf,
            new StringContent(validJson, Encoding.UTF8, "application/json")))
        {
            req.Headers.TryAddWithoutValidation("If-Match", "\"1\"");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.Conflict, ErrorCode.Conflict);
        }

        // Protected route edit without X-Confirm-Production -> 428 PRECONDITION_REQUIRED
        GatewayConfig protectedEdit = candidate with
        {
            Routes =
            [
                candidate.Routes[0] with { Label = "Updated Prod SQL" },
                candidate.Routes[1],
                candidate.Routes[2]
            ]
        };
        string protectedEditJson = JsonSerializer.Serialize<TunnelConfig>(protectedEdit, TunnelJsonOptions.Default);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Put, "/api/v1/config", AdminSid, AdminRole, adminCsrf,
            new StringContent(protectedEditJson, Encoding.UTF8, "application/json")))
        {
            req.Headers.TryAddWithoutValidation("If-Match", "\"1\"");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, (HttpStatusCode)428, ErrorCode.PreconditionRequired);
        }

        // Protected route edit WITH X-Confirm-Production: true -> 200 and new ETag "2"
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Put, "/api/v1/config", AdminSid, AdminRole, adminCsrf,
            new StringContent(protectedEditJson, Encoding.UTF8, "application/json")))
        {
            req.Headers.TryAddWithoutValidation("If-Match", "\"1\"");
            req.Headers.TryAddWithoutValidation("X-Confirm-Production", "true");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.Equal("\"2\"", resp.Headers.ETag?.Tag);
            Assert.Equal(2, harness.ConfigStore.CurrentRevision);
        }

        // Verify audit events recorded
        Assert.Contains(harness.AuditSink.Events, e => e.Action == "putConfig:outcome" && e.Outcome == "completed" && e.Revision == 2);
    }

    [Fact]
    public async Task TestRoute_EnforcesExistsEnabledAnd10SecondThrottle()
    {
        await using var harness = await ManagementTestHarness.CreateAsync();
        string opCsrf = await harness.FetchCsrfTokenAsync(OperatorSid, OperatorRole);

        // Missing route -> 404
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/missing-route/test", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.NotFound, ErrorCode.NotFound);
        }

        // Disabled route -> 403 ROUTE_DENIED
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-disabled/test", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.Forbidden, ErrorCode.RouteDenied);
        }

        // Enabled route -> 200 with 7 stages
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/test", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            DiagnosticDto? diag = JsonSerializer.Deserialize<DiagnosticDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(diag);
            Assert.Equal("sql-a", diag.RouteId);
            Assert.Equal(7, diag.Stages.Count);
            Assert.Equal(DiagnosticStageId.LocalListener, diag.Stages[0].Id);
            Assert.Equal(DiagnosticStageId.SqlAuth, diag.Stages[6].Id);
        }

        // Immediate repeat -> 429 RATE_LIMITED
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/test", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.TooManyRequests, ErrorCode.RateLimited);
        }

        // Advance clock past 10s cooldown -> 200 again
        harness.Clock.Advance(TimeSpan.FromSeconds(11));
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/test", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        Assert.Equal(2, harness.DiagnosticProbe.ProbeCallCount);
    }

    [Fact]
    public async Task DrainAndTerminateSession_WorkWhenAuthorizedAndAudited()
    {
        var features = new FeaturesConfig(Drain: true);
        await using var harness = await ManagementTestHarness.CreateAsync(features);
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);

        // Drain route
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/drain?seconds=120", AdminSid, AdminRole, adminCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            ActionResultDto? action = JsonSerializer.Deserialize<ActionResultDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(action);
            Assert.Equal(ActionOutcome.Completed, action.Outcome);
        }

        Assert.True(harness.RouteRegistry.GetRoute("sql-a")?.Draining);

        // Terminate existing session
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/sessions/22222222-2222-2222-2222-222222222222/terminate", AdminSid, AdminRole, adminCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        // Terminate missing session -> 404
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/sessions/22222222-2222-2222-2222-222222222222/terminate", AdminSid, AdminRole, adminCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.NotFound, ErrorCode.NotFound);
        }

        Assert.Contains(harness.AuditSink.Events, e => e.Action == "drainRoute" && e.Target == "sql-a");
        Assert.Contains(harness.AuditSink.Events, e => e.Action == "terminateSession" && e.Target == "22222222-2222-2222-2222-222222222222");
    }

    [Fact]
    public async Task P1ExportsAndProfileImportPreview_ReturnValidPayloadsAndHeaders()
    {
        var features = new FeaturesConfig(
            ProfileImportExport: true,
            SupportBundle: true,
            AuditExport: true);
        await using var harness = await ManagementTestHarness.CreateAsync(features);
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);
        string opCsrf = await harness.FetchCsrfTokenAsync(OperatorSid, OperatorRole);

        // Admin certificates includes eligible local certs
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/certificates", AdminSid, AdminRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            CertificatePageDto? certs = JsonSerializer.Deserialize<CertificatePageDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(certs);
            Assert.Equal(2, certs.Items.Count);
        }

        // exportProfiles
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/profiles/export", AdminSid, AdminRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            TunnelConfig? exported = JsonSerializer.Deserialize<TunnelConfig>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(exported);
            Assert.Equal("default", exported.InstanceId);
        }

        // previewImport normalizes revision to current revision without writing
        GatewayConfig importCandidate = ManagementTestHarness.CreateSampleGatewayConfig(features) with { Revision = 42 };
        string importJson = JsonSerializer.Serialize<TunnelConfig>(importCandidate, TunnelJsonOptions.Default);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/profiles/import-preview", AdminSid, AdminRole, adminCsrf,
            new StringContent(importJson, Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            ImportPreviewDto? preview = JsonSerializer.Deserialize<ImportPreviewDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(preview);
            Assert.True(preview.Valid);
            Assert.NotNull(preview.Candidate);
            Assert.Equal(1, preview.Candidate.Revision);
        }

        // exportSupport (operator allowed, ZIP + Content-Disposition)
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/support/export", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.Equal("application/zip", resp.Content.Headers.ContentType?.MediaType);
            ContentDispositionHeaderValue? disp = resp.Content.Headers.ContentDisposition;
            Assert.NotNull(disp);
            Assert.Equal("attachment", disp.DispositionType);
            Assert.Contains("sqltunnel-support", disp.FileName, StringComparison.Ordinal);

            byte[] zipBytes = await resp.Content.ReadAsByteArrayAsync();
            using var ms = new MemoryStream(zipBytes);
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
            Assert.NotNull(zip.GetEntry("status.json"));
        }

        // exportAudit (admin, ZIP + Content-Disposition + audited)
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/audit/export", AdminSid, AdminRole, adminCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.Equal("application/zip", resp.Content.Headers.ContentType?.MediaType);
            ContentDispositionHeaderValue? disp = resp.Content.Headers.ContentDisposition;
            Assert.NotNull(disp);
            Assert.Equal("attachment", disp.DispositionType);
            Assert.Contains("sqltunnel-audit", disp.FileName, StringComparison.Ordinal);

            byte[] zipBytes = await resp.Content.ReadAsByteArrayAsync();
            using var ms = new MemoryStream(zipBytes);
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
            Assert.NotNull(zip.GetEntry("manifest.json"));
            Assert.NotNull(zip.GetEntry("audit.jsonl"));
        }

        Assert.Contains(harness.AuditSink.Events, e => e.Action == "exportAudit");
    }

    [Fact]
    public async Task CursorPaginationAndLogFilters_EnforceBindingExpiryAndWindow()
    {
        await using var harness = await ManagementTestHarness.CreateAsync();

        // Traverse routes across pages with limit=2
        using HttpRequestMessage page1Req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/routes?limit=2", OperatorSid, OperatorRole);
        using HttpResponseMessage page1Resp = await harness.Client.SendAsync(page1Req);
        RoutePageDto page1 = JsonSerializer.Deserialize<RoutePageDto>(await page1Resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default)!;
        Assert.Equal(2, page1.Items.Count);
        Assert.NotNull(page1.NextCursor);

        // Wrong actor cannot reuse cursor
        using (HttpRequestMessage wrongActorReq = harness.CreateAuthorizedRequest(
            HttpMethod.Get, $"/api/v1/routes?limit=2&cursor={Uri.EscapeDataString(page1.NextCursor)}", AdminSid, AdminRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(wrongActorReq);
            await AssertProblemResponseAsync(resp, HttpStatusCode.BadRequest, ErrorCode.InvalidRequest);
        }

        // Wrong endpoint cannot reuse cursor
        using (HttpRequestMessage wrongOpReq = harness.CreateAuthorizedRequest(
            HttpMethod.Get, $"/api/v1/sessions?limit=2&cursor={Uri.EscapeDataString(page1.NextCursor)}", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(wrongOpReq);
            await AssertProblemResponseAsync(resp, HttpStatusCode.BadRequest, ErrorCode.InvalidRequest);
        }

        // Tampered cursor rejected
        using (HttpRequestMessage tamperedReq = harness.CreateAuthorizedRequest(
            HttpMethod.Get, $"/api/v1/routes?limit=2&cursor={Uri.EscapeDataString(page1.NextCursor + "x")}", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(tamperedReq);
            await AssertProblemResponseAsync(resp, HttpStatusCode.BadRequest, ErrorCode.InvalidRequest);
        }

        // Valid page 2
        using (HttpRequestMessage page2Req = harness.CreateAuthorizedRequest(
            HttpMethod.Get, $"/api/v1/routes?limit=2&cursor={Uri.EscapeDataString(page1.NextCursor)}", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(page2Req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            RoutePageDto page2 = JsonSerializer.Deserialize<RoutePageDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default)!;
            Assert.Single(page2.Items);
            Assert.Null(page2.NextCursor);
        }

        // Expired cursor (> 5 min) rejected
        harness.Clock.Advance(TimeSpan.FromMinutes(6));
        using (HttpRequestMessage expiredReq = harness.CreateAuthorizedRequest(
            HttpMethod.Get, $"/api/v1/routes?limit=2&cursor={Uri.EscapeDataString(page1.NextCursor)}", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(expiredReq);
            await AssertProblemResponseAsync(resp, HttpStatusCode.BadRequest, ErrorCode.InvalidRequest);
        }

        // Log filtering + >14d window rejection
        using (HttpRequestMessage filteredLogs = harness.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/v1/logs?level=error&routeId=sql-a", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(filteredLogs);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            LogPageDto logs = JsonSerializer.Deserialize<LogPageDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default)!;
            Assert.Single(logs.Items);
            Assert.Equal("EVT-003", logs.Items[0].EventId);
        }

        string from = Uri.EscapeDataString(harness.Clock.UtcNow.AddDays(-20).ToString("O"));
        string to = Uri.EscapeDataString(harness.Clock.UtcNow.ToString("O"));
        using (HttpRequestMessage windowTooWide = harness.CreateAuthorizedRequest(
            HttpMethod.Get, $"/api/v1/logs?from={from}&to={to}", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(windowTooWide);
            await AssertProblemResponseAsync(resp, HttpStatusCode.BadRequest, ErrorCode.InvalidRequest);
        }
    }

    [Fact]
    public async Task OpenApiDtos_SerializeRequiredNullablePropertiesExplicitlyAsNull()
    {
        var allP1 = new FeaturesConfig(
            Drain: true,
            ProfileImportExport: true,
            SupportBundle: true,
            AuditExport: true);
        await using var harness = await ManagementTestHarness.CreateAsync(allP1);
        string opCsrf = await harness.FetchCsrfTokenAsync(OperatorSid, OperatorRole);
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);

        // 1. RoutePageDto & RouteSummaryDto: explicit nextCursor: null, lastCheckedAt: null, localEndpoint: null, lastErrorCode: null
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/routes", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            AssertExplicitNull(doc.RootElement, "nextCursor");

            JsonElement disabledRoute = doc.RootElement
                .GetProperty("items")
                .EnumerateArray()
                .Single(e => e.GetProperty("id").GetString() == "sql-disabled");
            AssertExplicitNull(disabledRoute, "lastCheckedAt");
            AssertExplicitNull(disabledRoute, "localEndpoint");
            AssertExplicitNull(disabledRoute, "lastErrorCode");
        }

        // 2. SessionPageDto & SessionDto (including explicit identityId: null via ManagementJsonOptions)
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/sessions", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            AssertExplicitNull(doc.RootElement, "nextCursor");
        }

        var nullIdentitySessionPage = new SessionPageDto(
            [new SessionDto(Guid.NewGuid(), Guid.NewGuid(), "sql-a", null, SessionState.Connecting, harness.Clock.UtcNow, 0, 0)],
            null);
        using (JsonDocument sessionDoc = JsonDocument.Parse(JsonSerializer.Serialize(nullIdentitySessionPage, ManagementJsonOptions.Default)))
        {
            AssertExplicitNull(sessionDoc.RootElement, "nextCursor");
            AssertExplicitNull(sessionDoc.RootElement.GetProperty("items")[0], "identityId");
        }

        // 3. LogPageDto & LogEventDto: explicit nextCursor: null, errorCode: null (plus routeId/correlationId null)
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/logs", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            AssertExplicitNull(doc.RootElement, "nextCursor");
            JsonElement evt4 = doc.RootElement.GetProperty("items")[0];
            AssertExplicitNull(evt4, "errorCode");
        }

        var nullFieldsLogPage = new LogPageDto(
            [new LogEventDto(harness.Clock.UtcNow, "EVT-NULL", LogSeverity.Info, "msg", null, null, null)],
            null);
        using (JsonDocument logDoc = JsonDocument.Parse(JsonSerializer.Serialize(nullFieldsLogPage, ManagementJsonOptions.Default)))
        {
            AssertExplicitNull(logDoc.RootElement, "nextCursor");
            JsonElement logItem = logDoc.RootElement.GetProperty("items")[0];
            AssertExplicitNull(logItem, "routeId");
            AssertExplicitNull(logItem, "correlationId");
            AssertExplicitNull(logItem, "errorCode");
        }

        // 4. CertificatePageDto: explicit nextCursor: null (and non-nullable optional fields omitted when null)
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/certificates", OperatorSid, OperatorRole))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            AssertExplicitNull(doc.RootElement, "nextCursor");
        }

        // 5. DiagnosticStageDto: explicit code: null
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/test", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            JsonElement stage0 = doc.RootElement.GetProperty("stages")[0];
            AssertExplicitNull(stage0, "code");
        }

        // 6. ImportPreviewDto: explicit candidate: null when invalid
        GatewayConfig invalidCandidate = ManagementTestHarness.CreateSampleGatewayConfig(allP1) with { InstanceId = "" };
        string invalidJson = JsonSerializer.Serialize<TunnelConfig>(invalidCandidate, TunnelJsonOptions.Default);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/profiles/import-preview", AdminSid, AdminRole, adminCsrf,
            new StringContent(invalidJson, Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            AssertExplicitNull(doc.RootElement, "candidate");
        }
    }

    [Fact]
    public async Task CorrelationId_IsPreservedAcrossMiddlewareDispatcherHeadersBodyAndAudit()
    {
        await using var harness = await ManagementTestHarness.CreateAsync();
        string opCsrf = await harness.FetchCsrfTokenAsync(OperatorSid, OperatorRole);

        // 200 OK DiagnosticDto: header correlationId == body.correlationId == auditEvent.CorrelationId
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/sql-a/test", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Guid headerCorr = Guid.Parse(resp.Headers.GetValues("X-Correlation-ID").Single());
            DiagnosticDto? diag = JsonSerializer.Deserialize<DiagnosticDto>(await resp.Content.ReadAsStringAsync(), ManagementJsonOptions.Default);
            Assert.NotNull(diag);
            Assert.Equal(headerCorr, diag.CorrelationId);
            Assert.Contains(harness.AuditSink.Events, e => e.Action == OperationIds.TestRoute && e.CorrelationId == headerCorr);
        }

        // 404 NOT_FOUND problem: header correlationId == problem.correlationId
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/routes/does-not-exist/test", OperatorSid, OperatorRole, opCsrf))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, HttpStatusCode.NotFound, ErrorCode.NotFound);
        }
    }

    [Fact]
    public async Task Dispatcher_InternalTimeout_MapsToInternalError_NotTargetTimeout()
    {
        var clock = new SqlTunnel.TestFixtures.FakeClock();
        GatewayConfig cfg = ManagementTestHarness.CreateSampleGatewayConfig(FeaturesConfig.DefaultP0);
        using var dispatcher = new SqlTunnel.Management.Endpoints.ManagementCommandDispatcher(
            clock,
            new SlowConfigStore(cfg),
            new FakeConfigValidator(),
            new FakePolicyStore(cfg),
            new FakeRouteRegistry([]),
            new FakeSessionRegistry([]),
            new FakeCertificateInventory([]),
            new FakeLogEventStore([]),
            new FakeAuditSink(),
            new TimeoutDiagnosticProbe(),
            new FakeLifecycleController(clock, new FakeConfigStore(cfg), new FakeSessionRegistry([]), new FakeAuditSink(), new FakeLogEventStore([])),
            new StubCsrfIssuer());

        var caller = new AuthIdentity(OperatorSid, "DOMAIN\\op", ManagementRole.Operator, false);
        ManagementCommandResponse response = await dispatcher.DispatchAsync(
            new ManagementCommandRequest(1, OperationIds.TestRoute, new Dictionary<string, string> { ["id"] = "sql-a" }),
            caller,
            CancellationToken.None);

        Assert.Equal(500, response.Status);
        TunnelProblem problem = Assert.IsType<TunnelProblem>(response.Body);
        Assert.Equal(ErrorCode.InternalError, problem.Code);
    }

    [Fact]
    public async Task ClientExportAndPreviewImport_SanitizesLocalTrust_ValidatesCerts_ReportsDiffsAndConflicts_AndMutatesZeroConfig()
    {
        var features = new FeaturesConfig(MultipleGateways: true, ProfileImportExport: true);
        await using var harness = await ManagementTestHarness.CreateAsync(features, TunnelRole.Client, 8788);
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole, port: 8788);

        ClientConfig initialStored = Assert.IsType<ClientConfig>(harness.ConfigStore.Current);
        Assert.True(initialStored.LocalTrustAccepted);

        // 1. exportProfiles resets localTrustAccepted to false and normalizes IDs/fingerprints without mutating live config
        using (HttpRequestMessage exportReq = harness.CreateAuthorizedRequest(HttpMethod.Get, "/api/v1/profiles/export", AdminSid, AdminRole))
        {
            using HttpResponseMessage exportResp = await harness.Client.SendAsync(exportReq);
            Assert.Equal(HttpStatusCode.OK, exportResp.StatusCode);
            TunnelConfig? exportedTunnel = JsonSerializer.Deserialize<TunnelConfig>(
                await exportResp.Content.ReadAsStringAsync(),
                TunnelJsonOptions.Default);
            ClientConfig exported = Assert.IsType<ClientConfig>(exportedTunnel);
            Assert.False(exported.LocalTrustAccepted);
            Assert.Equal(initialStored.Profiles[0].Certificate.FingerprintSha256.ToUpperInvariant(), exported.Profiles[0].Certificate.FingerprintSha256);
        }

        Assert.True(Assert.IsType<ClientConfig>(harness.ConfigStore.Current).LocalTrustAccepted);
        Assert.Equal(1, harness.ConfigStore.CurrentRevision);

        // 2. previewImport with unknown certificate ('C'*64 not in CertInventory) reports UNKNOWN_CERTIFICATE and mutates zero config
        string unknownCertJson = JsonSerializer.Serialize<TunnelConfig>(initialStored with { LocalTrustAccepted = false }, TunnelJsonOptions.Default);
        using (HttpRequestMessage unknownCertReq = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/profiles/import-preview", AdminSid, AdminRole, adminCsrf,
            new StringContent(unknownCertJson, Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(unknownCertReq);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            ImportPreviewDto? preview = JsonSerializer.Deserialize<ImportPreviewDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(preview);
            Assert.False(preview.Valid);
            Assert.Null(preview.Candidate);
            Assert.NotEmpty(preview.FieldErrors);
            Assert.NotNull(preview.Conflicts);
            Assert.Contains(preview.Conflicts, c => c.Code == "UNKNOWN_CERTIFICATE");
        }

        Assert.Equal(1, harness.ConfigStore.CurrentRevision);
        Assert.Equal(initialStored, harness.ConfigStore.Current);

        // 3. previewImport with eligible cert ('A'*64), revision drift, diffs, and endpoint reassignment populates all diff/warning/conflict fields
        ProfileConfig updatedProfile = initialStored.Profiles[0] with
        {
            Label = "Cloud VM (Updated)",
            Certificate = new CertificateRef(CertificateStoreLocation.LocalMachine, new string('a', 64))
        };
        ProfileConfig addedProfile = updatedProfile with
        {
            Id = "azure-dr",
            Label = "Azure DR",
            Host = "dr.internal.example",
            ExpectedServerName = "dr.internal.example"
        };
        MappingConfig updatedMapping = initialStored.Mappings[0] with { Label = "SQL Server A (Renamed)" };
        MappingConfig reassignedMapping = new(
            "sql-c",
            "SQL Server C",
            RouteEnvironment.Staging,
            "azure-dr",
            "sql-c",
            "127.0.0.1",
            14332,
            true);

        ClientConfig validCandidate = initialStored with
        {
            Revision = 42,
            LocalTrustAccepted = false,
            Profiles = [updatedProfile, addedProfile],
            Mappings = [updatedMapping, reassignedMapping]
        };

        string validImportJson = JsonSerializer.Serialize<TunnelConfig>(validCandidate, TunnelJsonOptions.Default);
        using (HttpRequestMessage validReq = harness.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/v1/profiles/import-preview", AdminSid, AdminRole, adminCsrf,
            new StringContent(validImportJson, Encoding.UTF8, "application/json")))
        {
            using HttpResponseMessage resp = await harness.Client.SendAsync(validReq);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            ImportPreviewDto? preview = JsonSerializer.Deserialize<ImportPreviewDto>(await resp.Content.ReadAsStringAsync(), TunnelJsonOptions.Default);
            Assert.NotNull(preview);
            Assert.True(preview.Valid);
            ClientConfig normalized = Assert.IsType<ClientConfig>(preview.Candidate);
            Assert.Equal(1, normalized.Revision);
            Assert.False(normalized.LocalTrustAccepted);
            Assert.Equal(new string('A', 64), normalized.Profiles[0].Certificate.FingerprintSha256);

            Assert.Equal(["azure-dr"], preview.AddedProfileIds);
            Assert.Equal(["cloud-vm"], preview.UpdatedProfileIds);
            Assert.Equal(["sql-c"], preview.AddedMappingIds);
            Assert.Equal(["sql-a"], preview.UpdatedMappingIds);

            Assert.NotNull(preview.Warnings);
            Assert.Contains(preview.Warnings, w => w.Contains("localTrustAccepted is false", StringComparison.Ordinal));
            Assert.Contains(preview.Warnings, w => w.Contains("revision", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(preview.Warnings, w => w.Contains("sql-b", StringComparison.Ordinal));

            Assert.NotNull(preview.Conflicts);
            Assert.Contains(preview.Conflicts, c => c.Code == "ENDPOINT_REASSIGNMENT");
        }

        Assert.Equal(1, harness.ConfigStore.CurrentRevision);
        Assert.Equal(initialStored, harness.ConfigStore.Current);

        // 4. previewImport against ineligible cert fails with INELIGIBLE_CERTIFICATE
        var clock = new SqlTunnel.TestFixtures.FakeClock();
        string fpA = new('A', 64);
        var ineligibleInventory = new FakeCertificateInventory(
        [
            new(fpA, CertificateStoreLocation.LocalMachine, "CN=ineligible", clock.UtcNow.AddDays(-10), clock.UtcNow.AddDays(30), HasAccessibleKey: false, Eligible: false)
        ]);
        var clientCfgStore = new FakeConfigStore(initialStored);
        using var dispatcher = new SqlTunnel.Management.Endpoints.ManagementCommandDispatcher(
            clock,
            clientCfgStore,
            new ConfigValidator(),
            new FakePolicyStore(initialStored),
            new FakeRouteRegistry([]),
            new FakeSessionRegistry([]),
            ineligibleInventory,
            new FakeLogEventStore([]),
            new FakeAuditSink(),
            new TimeoutDiagnosticProbe(),
            new FakeLifecycleController(clock, clientCfgStore, new FakeSessionRegistry([]), new FakeAuditSink(), new FakeLogEventStore([])),
            new StubCsrfIssuer(),
            new ConfigValidationContext(features, RequireLocalTrustAccepted: true));

        ClientConfig certCandidate = initialStored with
        {
            Profiles = [initialStored.Profiles[0] with { Certificate = new CertificateRef(CertificateStoreLocation.LocalMachine, fpA) }]
        };
        JsonElement certCandidateJson = JsonSerializer.SerializeToElement<TunnelConfig>(certCandidate, TunnelJsonOptions.Default);
        ManagementCommandResponse ineligibleResp = await dispatcher.DispatchAsync(
            new ManagementCommandRequest(1, OperationIds.PreviewImport, Body: certCandidateJson),
            new AuthIdentity(AdminSid, @"DOMAIN\admin", ManagementRole.Admin, false),
            CancellationToken.None);

        Assert.Equal(200, ineligibleResp.Status);
        ImportPreviewDto ineligibleDto = Assert.IsType<ImportPreviewDto>(ineligibleResp.Body);
        Assert.False(ineligibleDto.Valid);
        Assert.Null(ineligibleDto.Candidate);
        Assert.NotNull(ineligibleDto.Conflicts);
        Assert.Contains(ineligibleDto.Conflicts, c => c.Code == "INELIGIBLE_CERTIFICATE");
    }

    [Fact]
    public async Task PutConfig_DeletingProtectedRoute_RequiresProductionConfirmation()
    {
        var features = new FeaturesConfig(ProductionProtection: true);
        await using var harness = await ManagementTestHarness.CreateAsync(features);
        string adminCsrf = await harness.FetchCsrfTokenAsync(AdminSid, AdminRole);

        GatewayConfig current = ManagementTestHarness.CreateSampleGatewayConfig(features);
        GatewayConfig deletedProtected = current with
        {
            Routes = [current.Routes[1], current.Routes[2]],
            Identities = [current.Identities[0] with { AllowedRouteIds = ["sql-b"] }]
        };

        string json = JsonSerializer.Serialize<TunnelConfig>(deletedProtected, TunnelJsonOptions.Default);
        using (HttpRequestMessage req = harness.CreateAuthorizedRequest(
            HttpMethod.Put, "/api/v1/config", AdminSid, AdminRole, adminCsrf,
            new StringContent(json, Encoding.UTF8, "application/json")))
        {
            req.Headers.TryAddWithoutValidation("If-Match", "\"1\"");
            using HttpResponseMessage resp = await harness.Client.SendAsync(req);
            await AssertProblemResponseAsync(resp, (HttpStatusCode)428, ErrorCode.PreconditionRequired);
        }

        Assert.Equal(1, harness.ConfigStore.CurrentRevision);
    }

    private static void AssertExplicitNull(JsonElement element, string propertyName)
    {
        Assert.True(element.TryGetProperty(propertyName, out JsonElement prop), $"Expected property '{propertyName}' to be present.");
        Assert.Equal(JsonValueKind.Null, prop.ValueKind);
    }

    private sealed class SlowConfigStore(TunnelConfig cfg) : SqlTunnel.Core.Abstractions.IConfigStore
    {
        public string ConfigFilePath => "C:\\test\\settings.json";
        public string DataRootPath => "C:\\test";
        public TunnelConfig? Current => cfg;
        public long CurrentRevision => cfg.Revision;
        public Task<TunnelConfig> LoadInitialAsync(CancellationToken cancellationToken) => Task.FromResult(cfg);
        public Task<ConfigCommitOutcome> CommitAsync(TunnelConfig candidate, long expectedRevision, string actorSid, bool confirmProduction, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class TimeoutDiagnosticProbe : SqlTunnel.Core.Abstractions.IDiagnosticProbe
    {
        public Task<DiagnosticResult> ProbeRouteAsync(string routeId, Guid correlationId, CancellationToken cancellationToken) =>
            throw new OperationCanceledException("Simulated internal timeout.");
    }

    private sealed class StubCsrfIssuer : SqlTunnel.Management.Endpoints.ICsrfTokenIssuer
    {
        public string IssueToken(AuthIdentity caller) => "stub-csrf-token-value";
        public bool ValidateToken(AuthIdentity caller, string? token) => true;
    }

    internal static async Task<TunnelProblem> AssertProblemResponseAsync(
        HttpResponseMessage response,
        HttpStatusCode expectedStatus,
        ErrorCode expectedCode)
    {
        Assert.Equal(expectedStatus, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        AssertSecurityHeaders(response);

        Guid headerCorrelationId = Guid.Parse(response.Headers.GetValues("X-Correlation-ID").Single());
        string json = await response.Content.ReadAsStringAsync();
        TunnelProblem? problem = JsonSerializer.Deserialize<TunnelProblem>(json, TunnelJsonOptions.Default);
        Assert.NotNull(problem);
        Assert.Equal($"urn:sqltunnel:error:{ErrorCatalog.Get(expectedCode).CodeString}", problem.Type);
        Assert.Equal((int)expectedStatus, problem.Status);
        Assert.Equal(expectedCode, problem.Code);
        Assert.NotEqual(Guid.Empty, problem.CorrelationId);
        Assert.Equal(headerCorrelationId, problem.CorrelationId);
        Assert.False(string.IsNullOrWhiteSpace(problem.Title));
        return problem;
    }

    internal static void AssertSecurityHeaders(HttpResponseMessage response)
    {
        Assert.True(response.Headers.Contains("X-Correlation-ID"));
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.True(response.Headers.Contains("Content-Security-Policy"));
        Assert.Contains("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").First());
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").First());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").First());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").First());
        Assert.DoesNotContain(response.Headers, h => h.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));
    }
}
