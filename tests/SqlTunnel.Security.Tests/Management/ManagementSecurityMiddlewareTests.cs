namespace SqlTunnel.Security.Tests.Management;

using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class ManagementSecurityMiddlewareTests
{
    private const string AdminSid = "S-1-5-21-1000-2000-3000-1001";
    private const string OperatorSid = "S-1-5-21-1000-2000-3000-1002";
    private const string OutsiderSid = "S-1-5-21-1000-2000-3000-9999";

    [Theory]
    [InlineData("10.0.0.5")]
    [InlineData("192.168.1.50")]
    [InlineData("2001:db8::1")]
    public async Task InvokeAsync_NonLoopbackRemoteIp_IsRejectedWith403(string remoteIp)
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) = CreateMiddleware(clock);

        DefaultHttpContext context = CreateContext(
            HttpMethods.Get,
            remoteIp: IPAddress.Parse(remoteIp),
            host: "127.0.0.1:8787",
            actorSid: AdminSid);

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(context);
        Assert.Equal(403, context.Response.StatusCode);
        Assert.Equal(ErrorCode.AccessDenied, problem.Code);
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Fact]
    public async Task InvokeAsync_NullRemoteIpInProductionMode_IsRejected()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) = CreateMiddleware(clock);

        DefaultHttpContext context = CreateContext(
            HttpMethods.Get,
            remoteIp: null,
            host: "127.0.0.1:8787",
            actorSid: AdminSid);

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        Assert.Equal(403, context.Response.StatusCode);
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Fact]
    public async Task InvokeAsync_Ipv6LoopbackListener_AcceptsIpv6HostAndLoopback()
    {
        FakeClock clock = new();
        ManagementSecurityOptions options = new() { BindAddress = "::1", Port = 8787 };
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) =
            CreateMiddleware(clock, options: options);

        DefaultHttpContext context = CreateContext(
            HttpMethods.Get,
            remoteIp: IPAddress.IPv6Loopback,
            host: "[::1]:8787",
            actorSid: AdminSid);

        await middleware.InvokeAsync(context);

        Assert.Equal(1, nextCount.Value);
        Assert.Equal(200, context.Response.StatusCode);
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Theory]
    [InlineData("localhost:8787")]
    [InlineData("evil.attacker.com:8787")]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.1:9999")]
    [InlineData("[::1]:8787")]
    public async Task InvokeAsync_HostHeaderAttack_IsRejectedWith403OriginDenied(string hostHeader)
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) = CreateMiddleware(clock);

        DefaultHttpContext context = CreateContext(
            HttpMethods.Get,
            remoteIp: IPAddress.Loopback,
            host: hostHeader,
            actorSid: AdminSid);

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(context);
        Assert.Equal(403, context.Response.StatusCode);
        Assert.Equal(ErrorCode.OriginDenied, problem.Code);
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Fact]
    public async Task InvokeAsync_MissingHostHeader_IsRejectedWith400()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) = CreateMiddleware(clock);

        DefaultHttpContext context = CreateContext(
            HttpMethods.Get,
            remoteIp: IPAddress.Loopback,
            host: null,
            actorSid: AdminSid);

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(context);
        Assert.Equal(400, context.Response.StatusCode);
        Assert.Equal(ErrorCode.InvalidRequest, problem.Code);
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Fact]
    public async Task InvokeAsync_UnauthenticatedCaller_IsRejectedWith401AndNegotiateChallenge()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) = CreateMiddleware(clock);

        DefaultHttpContext context = CreateContext(
            HttpMethods.Get,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: null);

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(context);
        Assert.Equal(401, context.Response.StatusCode);
        Assert.Equal(ErrorCode.AuthRequired, problem.Code);
        Assert.Equal("Negotiate", context.Response.Headers["WWW-Authenticate"].ToString());
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Fact]
    public async Task InvokeAsync_NonMemberCaller_IsRejectedWith403AccessDenied()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) = CreateMiddleware(clock);

        DefaultHttpContext context = CreateContext(
            HttpMethods.Get,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: OutsiderSid);

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(context);
        Assert.Equal(403, context.Response.StatusCode);
        Assert.Equal(ErrorCode.AccessDenied, problem.Code);
    }

    [Theory]
    [InlineData("POST", "https://evil.example")]
    [InlineData("POST", "http://localhost:8787")]
    [InlineData("PUT", "http://127.0.0.1:9999")]
    [InlineData("DELETE", "null")]
    [InlineData("POST", null)]
    public async Task InvokeAsync_CrossOriginOrMissingOriginMutation_IsRejectedBeforeMutation(
        string method,
        string? origin)
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService csrf, Counter nextCount) = CreateMiddleware(clock);
        string validToken = csrf.IssueToken(AdminSid);

        DefaultHttpContext context = CreateContext(
            method,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: origin,
            csrfToken: validToken);

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(context);
        Assert.Equal(403, context.Response.StatusCode);
        Assert.Equal(ErrorCode.OriginDenied, problem.Code);
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Fact]
    public async Task InvokeAsync_CrossSiteSecFetchSiteHeader_IsRejected()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService csrf, Counter nextCount) = CreateMiddleware(clock);
        string validToken = csrf.IssueToken(AdminSid);

        DefaultHttpContext context = CreateContext(
            HttpMethods.Post,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: validToken);
        context.Request.Headers["Sec-Fetch-Site"] = "cross-site";

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(context);
        Assert.Equal(403, context.Response.StatusCode);
        Assert.Equal(ErrorCode.OriginDenied, problem.Code);
    }

    [Theory]
    [InlineData("POST", null)]
    [InlineData("PUT", "")]
    [InlineData("DELETE", "invalid-token")]
    public async Task InvokeAsync_MissingOrMalformedCsrfOnMutation_IsRejectedWith403(
        string method,
        string? csrfToken)
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) = CreateMiddleware(clock);

        DefaultHttpContext context = CreateContext(
            method,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: csrfToken);

        await middleware.InvokeAsync(context);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(context);
        Assert.Equal(403, context.Response.StatusCode);
        Assert.Contains("CSRF_INVALID", problem.Detail, StringComparison.Ordinal);
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Fact]
    public async Task InvokeAsync_WrongUserOrExpiredCsrfToken_IsRejectedWith403()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService csrf, Counter nextCount) = CreateMiddleware(clock);

        string operatorToken = csrf.IssueToken(OperatorSid);
        DefaultHttpContext wrongUserContext = CreateContext(
            HttpMethods.Post,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: operatorToken);

        await middleware.InvokeAsync(wrongUserContext);
        Assert.Equal(403, wrongUserContext.Response.StatusCode);
        Assert.Equal(0, nextCount.Value);

        string adminToken = csrf.IssueToken(AdminSid);
        clock.Advance(TimeSpan.FromMinutes(31));

        DefaultHttpContext expiredContext = CreateContext(
            HttpMethods.Post,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: adminToken);

        await middleware.InvokeAsync(expiredContext);
        Assert.Equal(403, expiredContext.Response.StatusCode);
        Assert.Equal(0, nextCount.Value);
    }

    [Fact]
    public async Task InvokeAsync_StripsCorsHeadersAndSetsMandatorySecurityHeadersOnAllResponses()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService _, Counter nextCount) = CreateMiddleware(
            clock,
            onNext: ctx =>
            {
                ctx.Response.Headers["Access-Control-Allow-Origin"] = "*";
                ctx.Response.Headers["Access-Control-Allow-Credentials"] = "true";
                return Task.CompletedTask;
            });

        DefaultHttpContext context = CreateContext(
            HttpMethods.Get,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: OperatorSid);

        await middleware.InvokeAsync(context);

        Assert.Equal(1, nextCount.Value);
        Assert.Equal(200, context.Response.StatusCode);
        AssertMandatorySecurityHeaders(context.Response);
    }

    [Fact]
    public async Task InvokeAsync_OperatorDeniedAdminEndpoint_AllowedOperatorEndpoint()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService csrf, Counter nextCount) = CreateMiddleware(clock);
        string operatorToken = csrf.IssueToken(OperatorSid);

        DefaultHttpContext adminEndpointContext = CreateContext(
            HttpMethods.Put,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: OperatorSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: operatorToken,
            requiredRole: ManagementRole.Admin);

        await middleware.InvokeAsync(adminEndpointContext);

        Assert.Equal(0, nextCount.Value);
        TunnelProblem problem = await ReadProblemAsync(adminEndpointContext);
        Assert.Equal(403, adminEndpointContext.Response.StatusCode);
        Assert.Equal(ErrorCode.AccessDenied, problem.Code);

        DefaultHttpContext operatorEndpointContext = CreateContext(
            HttpMethods.Post,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: OperatorSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: operatorToken,
            requiredRole: ManagementRole.Operator);

        await middleware.InvokeAsync(operatorEndpointContext);

        Assert.Equal(1, nextCount.Value);
        Assert.Equal(200, operatorEndpointContext.Response.StatusCode);
    }

    [Fact]
    public async Task InvokeAsync_ExceedingOneMiBBody_ByContentLengthOrStreamedBody_Returns413()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService csrf, Counter nextCount) = CreateMiddleware(
            clock,
            onNext: async ctx =>
            {
                using MemoryStream ms = new();
                await ctx.Request.Body.CopyToAsync(ms, ctx.RequestAborted);
            });
        string token = csrf.IssueToken(AdminSid);

        // Case 1: Content-Length > 1 MiB
        DefaultHttpContext contentLengthContext = CreateContext(
            HttpMethods.Put,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: token);
        contentLengthContext.Request.ContentLength = ManagementSecurityOptions.DefaultMaxRequestBodyBytes + 1;

        await middleware.InvokeAsync(contentLengthContext);
        Assert.Equal(0, nextCount.Value);
        Assert.Equal(413, contentLengthContext.Response.StatusCode);
        TunnelProblem clProblem = await ReadProblemAsync(contentLengthContext);
        Assert.Contains("PAYLOAD_TOO_LARGE", clProblem.Detail, StringComparison.Ordinal);

        // Case 2: Streamed body > 1 MiB without Content-Length (chunked simulation)
        DefaultHttpContext streamedContext = CreateContext(
            HttpMethods.Put,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: token);
        byte[] oversized = new byte[ManagementSecurityOptions.DefaultMaxRequestBodyBytes + 1];
        streamedContext.Request.Body = new MemoryStream(oversized);

        await middleware.InvokeAsync(streamedContext);
        Assert.Equal(413, streamedContext.Response.StatusCode);
        TunnelProblem streamProblem = await ReadProblemAsync(streamedContext);
        Assert.Contains("PAYLOAD_TOO_LARGE", streamProblem.Detail, StringComparison.Ordinal);

        // Case 3: Exact 1 MiB body succeeds
        DefaultHttpContext exactContext = CreateContext(
            HttpMethods.Put,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: token);
        byte[] exactBytes = new byte[ManagementSecurityOptions.DefaultMaxRequestBodyBytes];
        exactContext.Request.Body = new MemoryStream(exactBytes);
        exactContext.Request.ContentLength = exactBytes.Length;

        await middleware.InvokeAsync(exactContext);
        Assert.Equal(200, exactContext.Response.StatusCode);
    }

    [Fact]
    public async Task InvokeAsync_SlidingWindowWriteRateLimiter_Enforces10WritesPerMinute()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService csrf, Counter nextCount) = CreateMiddleware(clock);
        string token = csrf.IssueToken(AdminSid);

        for (int i = 0; i < 10; i++)
        {
            DefaultHttpContext okContext = CreateContext(
                HttpMethods.Post,
                remoteIp: IPAddress.Loopback,
                host: "127.0.0.1:8787",
                actorSid: AdminSid,
                origin: "http://127.0.0.1:8787",
                csrfToken: token);

            await middleware.InvokeAsync(okContext);
            Assert.Equal(200, okContext.Response.StatusCode);
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(10, nextCount.Value);

        // 11th write within 60s window is rate-limited
        DefaultHttpContext limitedContext = CreateContext(
            HttpMethods.Post,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: token);

        await middleware.InvokeAsync(limitedContext);
        Assert.Equal(10, nextCount.Value);
        Assert.Equal(429, limitedContext.Response.StatusCode);
        TunnelProblem problem = await ReadProblemAsync(limitedContext);
        Assert.Equal(ErrorCode.RateLimited, problem.Code);
        Assert.True(limitedContext.Response.Headers.ContainsKey("Retry-After"));
        AssertMandatorySecurityHeaders(limitedContext.Response);

        // GET requests are not blocked by write rate limit
        DefaultHttpContext getContext = CreateContext(
            HttpMethods.Get,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid);
        await middleware.InvokeAsync(getContext);
        Assert.Equal(200, getContext.Response.StatusCode);

        // Advance past oldest write window (10s elapsed + 51s = 61s from first write)
        clock.Advance(TimeSpan.FromSeconds(51));
        DefaultHttpContext recoveredContext = CreateContext(
            HttpMethods.Post,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: AdminSid,
            origin: "http://127.0.0.1:8787",
            csrfToken: token);
        await middleware.InvokeAsync(recoveredContext);
        Assert.Equal(200, recoveredContext.Response.StatusCode);
    }

    [Fact]
    public async Task InvokeAsync_PerActorRateLimiter_LimitsActorAWithoutBlockingActorB()
    {
        FakeClock clock = new();
        (ManagementSecurityMiddleware middleware, CsrfTokenService csrf, Counter nextCount) = CreateMiddleware(clock);
        string actorASid = AdminSid;
        string actorBSid = "S-1-5-21-1000-2000-3000-1003";
        string tokenA = csrf.IssueToken(actorASid);
        string tokenB = csrf.IssueToken(actorBSid);

        for (int i = 0; i < 10; i++)
        {
            DefaultHttpContext okContextA = CreateContext(
                HttpMethods.Post,
                remoteIp: IPAddress.Loopback,
                host: "127.0.0.1:8787",
                actorSid: actorASid,
                origin: "http://127.0.0.1:8787",
                csrfToken: tokenA);

            await middleware.InvokeAsync(okContextA);
            Assert.Equal(200, okContextA.Response.StatusCode);
        }

        // Actor A's 11th write is rate-limited with 429
        DefaultHttpContext blockedA = CreateContext(
            HttpMethods.Post,
            remoteIp: IPAddress.Loopback,
            host: "127.0.0.1:8787",
            actorSid: actorASid,
            origin: "http://127.0.0.1:8787",
            csrfToken: tokenA);
        await middleware.InvokeAsync(blockedA);
        Assert.Equal(429, blockedA.Response.StatusCode);
        TunnelProblem problemA = await ReadProblemAsync(blockedA);
        Assert.Equal(ErrorCode.RateLimited, problemA.Code);

        // Actor B still has an independent quota of 10 writes
        for (int i = 0; i < 10; i++)
        {
            DefaultHttpContext okContextB = CreateContext(
                HttpMethods.Post,
                remoteIp: IPAddress.Loopback,
                host: "127.0.0.1:8787",
                actorSid: actorBSid,
                origin: "http://127.0.0.1:8787",
                csrfToken: tokenB);

            await middleware.InvokeAsync(okContextB);
            Assert.Equal(200, okContextB.Response.StatusCode);
        }

        Assert.Equal(20, nextCount.Value);
    }

    [Fact]
    public void SlidingWindowWriteRateLimiter_PrunesExpiredActorsAndEnforcesMaxActorCap()
    {
        FakeClock clock = new();
        SlidingWindowWriteRateLimiter limiter = new(clock, maxRequests: 2, window: TimeSpan.FromMinutes(1), maxActors: 3);

        Assert.True(limiter.TryAcquire("S-1-5-21-1", out _));
        Assert.True(limiter.TryAcquire("S-1-5-21-2", out _));
        Assert.True(limiter.TryAcquire("S-1-5-21-3", out _));
        Assert.Equal(3, limiter.TrackedActorCount);

        // Adding a 4th actor while all 3 are still active evicts the oldest LRU actor to stay bounded at maxActors=3
        Assert.True(limiter.TryAcquire("S-1-5-21-4", out _));
        Assert.Equal(3, limiter.TrackedActorCount);

        // Advance past window: expired actors are pruned on next acquisition
        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.True(limiter.TryAcquire("S-1-5-21-5", out _));
        Assert.Equal(1, limiter.TrackedActorCount);
    }

    [Fact]
    public async Task LiveKestrelLoopback_EnforcesCsrfOriginHostAndHeadersEndToEnd()
    {
        int port = FindFreeLoopbackPort();
        FakeClock clock = new();
        CsrfTokenService csrfService = new(clock);
        StubRoleResolver roleResolver = new();
        ManagementSecurityOptions options = new() { BindAddress = "127.0.0.1", Port = port };

        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, port));
        builder.Logging.ClearProviders();
        builder.Services
            .AddAuthentication("TestWindows")
            .AddScheme<AuthenticationSchemeOptions, TestAuthHandler>("TestWindows", _ => { });

        await using WebApplication app = builder.Build();
        app.UseAuthentication();
        app.Use(async (context, next) =>
        {
            ManagementSecurityMiddleware middleware = new(
                next,
                options,
                roleResolver,
                csrfService,
                clock);
            await middleware.InvokeAsync(context);
        });

        app.MapGet("/api/v1/csrf", (HttpContext ctx) =>
        {
            AuthIdentity identity = ctx.GetManagementIdentity()!;
            return Results.Ok(new CsrfDto(csrfService.IssueToken(identity.ActorSid)));
        });

        app.MapPost("/api/v1/routes/{id}/test", (string id) =>
            Results.Ok(new { routeId = id, ok = true }));

        await app.StartAsync();
        try
        {
            using HttpClient client = new() { BaseAddress = new Uri($"http://127.0.0.1:{port}") };

            // 1. Fetch CSRF token over loopback
            HttpResponseMessage csrfResponse = await client.GetAsync("/api/v1/csrf");
            Assert.Equal(HttpStatusCode.OK, csrfResponse.StatusCode);
            AssertMandatoryHttpHeaders(csrfResponse);
            string csrfJson = await csrfResponse.Content.ReadAsStringAsync();
            CsrfDto? csrfDto = JsonSerializer.Deserialize<CsrfDto>(csrfJson, TunnelJsonOptions.Default);
            Assert.NotNull(csrfDto);

            // 2. Reject cross-origin POST
            using HttpRequestMessage crossOriginPost = new(HttpMethod.Post, "/api/v1/routes/sql-1/test");
            crossOriginPost.Headers.Add("Origin", "https://evil.example");
            crossOriginPost.Headers.Add(ManagementSecurityMiddleware.CsrfHeaderName, csrfDto.Token);
            HttpResponseMessage crossOriginResponse = await client.SendAsync(crossOriginPost);
            Assert.Equal(HttpStatusCode.Forbidden, crossOriginResponse.StatusCode);
            AssertMandatoryHttpHeaders(crossOriginResponse);

            // 3. Reject DNS-rebinding Host header
            using HttpRequestMessage rebindGet = new(HttpMethod.Get, "/api/v1/csrf");
            rebindGet.Headers.Host = $"evil.com:{port}";
            HttpResponseMessage rebindResponse = await client.SendAsync(rebindGet);
            Assert.Equal(HttpStatusCode.Forbidden, rebindResponse.StatusCode);
            AssertMandatoryHttpHeaders(rebindResponse);

            // 4. Valid same-origin POST with CSRF succeeds
            using HttpRequestMessage validPost = new(HttpMethod.Post, "/api/v1/routes/sql-1/test");
            validPost.Headers.Add("Origin", $"http://127.0.0.1:{port}");
            validPost.Headers.Add(ManagementSecurityMiddleware.CsrfHeaderName, csrfDto.Token);
            HttpResponseMessage validResponse = await client.SendAsync(validPost);
            Assert.Equal(HttpStatusCode.OK, validResponse.StatusCode);
            AssertMandatoryHttpHeaders(validResponse);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static (ManagementSecurityMiddleware Middleware, CsrfTokenService Csrf, Counter NextCount) CreateMiddleware(
        IClock clock,
        ManagementSecurityOptions? options = null,
        Func<HttpContext, Task>? onNext = null)
    {
        Counter nextCount = new();
        CsrfTokenService csrf = new(clock);
        StubRoleResolver resolver = new();

        RequestDelegate next = async ctx =>
        {
            nextCount.Increment();
            if (onNext is not null)
            {
                await onNext(ctx);
            }
        };

        ManagementSecurityMiddleware middleware = new(
            next,
            options ?? new ManagementSecurityOptions { BindAddress = "127.0.0.1", Port = 8787 },
            resolver,
            csrf,
            clock);

        return (middleware, csrf, nextCount);
    }

    private static DefaultHttpContext CreateContext(
        string method,
        IPAddress? remoteIp,
        string? host,
        string? actorSid,
        string? origin = null,
        string? csrfToken = null,
        ManagementRole? requiredRole = null)
    {
        DefaultHttpContext context = new();
        context.Request.Method = method;
        context.Request.Path = "/api/v1/test";
        context.Connection.RemoteIpAddress = remoteIp;
        context.Response.Body = new MemoryStream();

        if (host is not null)
        {
            context.Request.Headers.Host = host;
        }

        if (origin is not null)
        {
            context.Request.Headers.Origin = origin;
        }

        if (csrfToken is not null)
        {
            context.Request.Headers[ManagementSecurityMiddleware.CsrfHeaderName] = csrfToken;
        }

        if (actorSid is not null)
        {
            ClaimsIdentity identity = new(
                [new Claim(ClaimTypes.PrimarySid, actorSid), new Claim(ClaimTypes.Name, $@"TEST\{actorSid}")],
                "Negotiate");
            context.User = new ClaimsPrincipal(identity);
        }

        if (requiredRole.HasValue)
        {
            Endpoint endpoint = new(
                _ => Task.CompletedTask,
                new EndpointMetadataCollection(new RequiredRoleAttribute(requiredRole.Value)),
                "test-endpoint");
            context.SetEndpoint(endpoint);
        }

        return context;
    }

    private static async Task<TunnelProblem> ReadProblemAsync(HttpContext context)
    {
        context.Response.Body.Position = 0;
        using StreamReader reader = new(context.Response.Body, Encoding.UTF8, leaveOpen: true);
        string body = await reader.ReadToEndAsync();
        TunnelProblem? problem = JsonSerializer.Deserialize<TunnelProblem>(body, TunnelJsonOptions.Default);
        Assert.NotNull(problem);
        Assert.StartsWith("application/problem+json", context.Response.ContentType, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(context.GetManagementCorrelationId(), problem.CorrelationId);
        return problem;
    }

    private static void AssertMandatorySecurityHeaders(HttpResponse response)
    {
        Assert.Equal("no-store", response.Headers["Cache-Control"].ToString());
        Assert.Equal(ManagementSecurityMiddleware.ContentSecurityPolicyValue, response.Headers["Content-Security-Policy"].ToString());
        Assert.Equal("nosniff", response.Headers["X-Content-Type-Options"].ToString());
        Assert.Equal("no-referrer", response.Headers["Referrer-Policy"].ToString());
        Assert.Equal("DENY", response.Headers["X-Frame-Options"].ToString());
        Assert.True(Guid.TryParse(response.Headers[ManagementSecurityMiddleware.CorrelationIdHeaderName].ToString(), out _));

        foreach (string key in response.Headers.Keys)
        {
            Assert.False(key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase), $"Unexpected CORS header: {key}");
        }
    }

    private static void AssertMandatoryHttpHeaders(HttpResponseMessage response)
    {
        Assert.True(response.Headers.CacheControl?.NoStore == true);
        Assert.Equal(
            ManagementSecurityMiddleware.ContentSecurityPolicyValue,
            Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
        Assert.Equal("DENY", Assert.Single(response.Headers.GetValues("X-Frame-Options")));

        foreach (KeyValuePair<string, IEnumerable<string>> header in response.Headers)
        {
            Assert.False(
                header.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase),
                $"Unexpected CORS header: {header.Key}");
        }
    }

    private static int FindFreeLoopbackPort()
    {
        using System.Net.Sockets.TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private sealed class Counter
    {
        public int Value { get; private set; }

        public void Increment() => Value++;
    }

    private sealed class StubRoleResolver : IWindowsRoleResolver
    {
        public RoleResolutionResult Resolve(ClaimsPrincipal? principal)
        {
            string? sid = principal?.FindFirstValue(ClaimTypes.PrimarySid);
            return sid switch
            {
                AdminSid or "S-1-5-21-1000-2000-3000-1003" => new RoleResolutionResult(
                    ResolvedManagementRole.Admin,
                    new AuthIdentity(sid, $@"DOMAIN\{sid}", ManagementRole.Admin, false)),
                OperatorSid => new RoleResolutionResult(
                    ResolvedManagementRole.Operator,
                    new AuthIdentity(OperatorSid, @"DOMAIN\operator", ManagementRole.Operator, false)),
                _ => RoleResolutionResult.Denied
            };
        }

        public RoleResolutionResult ResolveCurrentWindowsIdentity() => RoleResolutionResult.Denied;
    }

    private sealed class TestAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            ClaimsIdentity identity = new(
                [new Claim(ClaimTypes.PrimarySid, AdminSid), new Claim(ClaimTypes.Name, @"DOMAIN\admin")],
                "TestWindows");
            AuthenticationTicket ticket = new(new ClaimsPrincipal(identity), Scheme.Name);
            return Task.FromResult(AuthenticateResult.Success(ticket));
        }
    }
}
