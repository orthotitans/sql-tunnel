namespace SqlTunnel.Windows.Tests.Tray;

using System.Net;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Pipe;
using SqlTunnel.Tray;
using Xunit;

public sealed class TrayClientApiTests
{
    [Fact]
    public async Task HttpTrayClientApi_FetchesStatusAndPaginatedRoutes()
    {
        StatusDto expectedStatus = CreateStatus();
        RouteSummaryDto route1 = CreateRoute("m1", "127.0.0.1:14331");
        RouteSummaryDto route2 = CreateRoute("m2", "127.0.0.1:14332");

        StubHttpMessageHandler handler = new(request =>
        {
            string pathAndQuery = request.RequestUri!.PathAndQuery;
            if (pathAndQuery == "/api/v1/status")
            {
                return JsonResponse(HttpStatusCode.OK, expectedStatus);
            }

            if (pathAndQuery == "/api/v1/routes?limit=200")
            {
                return JsonResponse(HttpStatusCode.OK, new RoutePageDto([route1], "page-2"));
            }

            if (pathAndQuery == "/api/v1/routes?limit=200&cursor=page-2")
            {
                return JsonResponse(HttpStatusCode.OK, new RoutePageDto([route2], null));
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using HttpTrayClientApi api = new(new Uri("http://127.0.0.1:8788/"), handler);

        StatusDto status = await api.GetStatusAsync();
        IReadOnlyList<RouteSummaryDto> routes = await api.ListRoutesAsync();

        Assert.Equal("default", status.InstanceId);
        Assert.Equal(2, routes.Count);
        Assert.Equal("m1", routes[0].Id);
        Assert.Equal("m2", routes[1].Id);
    }

    [Fact]
    public async Task HttpTrayClientApi_ProblemDetails_ThrowsTypedTrayApiException()
    {
        Guid correlationId = Guid.NewGuid();
        TunnelProblem problem = ErrorCatalog.ToProblem(ErrorCode.AccessDenied, correlationId, "Caller is not authorized.");
        StubHttpMessageHandler handler = new(_ => JsonResponse(HttpStatusCode.Forbidden, problem));

        using HttpTrayClientApi api = new(new Uri("http://127.0.0.1:8788/"), handler);

        TrayApiException ex = await Assert.ThrowsAsync<TrayApiException>(() => api.GetStatusAsync());
        Assert.Equal(403, ex.StatusCode);
        Assert.Equal(ErrorCode.AccessDenied, ex.ErrorCode);
        Assert.True(ex.IsAuthorizationFailure);
        Assert.Contains("not authorized", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HttpTrayClientApi_OversizedResponse_IsRejected()
    {
        byte[] oversized = new byte[NamedPipeConstants.MaxResponseBytes + 128];
        Array.Fill(oversized, (byte)' ');
        StubHttpMessageHandler handler = new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(oversized)
        });

        using HttpTrayClientApi api = new(new Uri("http://127.0.0.1:8788/"), handler);

        TrayApiException ex = await Assert.ThrowsAsync<TrayApiException>(() => api.GetStatusAsync());
        Assert.Contains("maximum bounded size", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CompositeTrayClientApi_RespectsPreferPipeAndFailsClosedOnAuthError()
    {
        StatusDto pipeStatus = CreateStatus("pipe-inst");
        StatusDto httpStatus = CreateStatus("http-inst");

        StubTrayApi pipeOk = new() { StatusResult = pipeStatus };
        StubTrayApi httpOk = new() { StatusResult = httpStatus };

        // preferPipe=false uses HTTP
        CompositeTrayClientApi httpPreferred = new(pipeOk, httpOk, preferPipe: false);
        Assert.Equal("http-inst", (await httpPreferred.GetStatusAsync()).InstanceId);
        Assert.Equal(0, pipeOk.Calls);
        Assert.Equal(1, httpOk.Calls);

        // preferPipe=true uses Pipe when healthy
        CompositeTrayClientApi pipePreferred = new(pipeOk, httpOk, preferPipe: true);
        Assert.Equal("pipe-inst", (await pipePreferred.GetStatusAsync()).InstanceId);
        Assert.Equal(1, pipeOk.Calls);
        Assert.Equal(1, httpOk.Calls);

        // preferPipe=true falls back to HTTP on IOException
        StubTrayApi pipeDown = new() { Exception = new IOException("Pipe not found") };
        CompositeTrayClientApi pipeFallback = new(pipeDown, httpOk, preferPipe: true);
        Assert.Equal("http-inst", (await pipeFallback.GetStatusAsync()).InstanceId);
        Assert.Equal(2, httpOk.Calls);

        // preferPipe=true NEVER falls back on AccessDenied / AuthRequired
        StubTrayApi pipeDenied = new() { Exception = new TrayApiException("Denied", 403, ErrorCode.AccessDenied) };
        CompositeTrayClientApi pipeAuthFail = new(pipeDenied, httpOk, preferPipe: true);
        await Assert.ThrowsAsync<TrayApiException>(() => pipeAuthFail.GetStatusAsync());
        Assert.Equal(2, httpOk.Calls);
    }

    [Fact]
    public async Task CompositeTrayClientApi_HttpPreferred_FallsBackToPipeOnHttpFailure_AndFailsClosedOnAuth()
    {
        StatusDto pipeStatus = CreateStatus("pipe-fallback");
        RouteSummaryDto[] pipeRoutes = [CreateRoute("m1", "127.0.0.1:14331")];

        // 1. HTTP refused / disabled -> automatic fallback to Named Pipe
        StubTrayApi pipeOk = new() { StatusResult = pipeStatus, RoutesResult = pipeRoutes };
        StubTrayApi httpRefused = new() { Exception = new HttpRequestException("Connection refused") };
        CompositeTrayClientApi fallbackOnHttpRefusal = new(pipeOk, httpRefused, preferPipe: false);

        Assert.Equal("pipe-fallback", (await fallbackOnHttpRefusal.GetStatusAsync()).InstanceId);
        Assert.Single(await fallbackOnHttpRefusal.ListRoutesAsync());
        Assert.Equal(2, httpRefused.Calls);
        Assert.Equal(2, pipeOk.Calls);

        // 2. Non-caller timeout / IO failure on HTTP -> automatic fallback to Named Pipe
        StubTrayApi httpTimeout = new() { Exception = new TaskCanceledException("Request timed out") };
        CompositeTrayClientApi fallbackOnTimeout = new(pipeOk, httpTimeout, preferPipe: false);
        Assert.Equal("pipe-fallback", (await fallbackOnTimeout.GetStatusAsync()).InstanceId);
        Assert.Equal(3, pipeOk.Calls);

        // 3. HTTP 401/403 authorization failure MUST fail closed without falling back to Pipe
        StubTrayApi httpUnauth = new() { Exception = new TrayApiException("Unauthorized", 401, ErrorCode.AuthRequired) };
        CompositeTrayClientApi failClosed401 = new(pipeOk, httpUnauth, preferPipe: false);
        await Assert.ThrowsAsync<TrayApiException>(() => failClosed401.GetStatusAsync());
        Assert.Equal(3, pipeOk.Calls);

        StubTrayApi httpForbidden = new() { Exception = new TrayApiException("Forbidden", 403, ErrorCode.AccessDenied) };
        CompositeTrayClientApi failClosed403 = new(pipeOk, httpForbidden, preferPipe: false);
        await Assert.ThrowsAsync<TrayApiException>(() => failClosed403.ListRoutesAsync());
        Assert.Equal(3, pipeOk.Calls);

        // 4. Caller cancellation MUST propagate without calling Pipe
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        StubTrayApi httpCancelled = new() { Exception = new OperationCanceledException(cts.Token) };
        CompositeTrayClientApi callerCancel = new(pipeOk, httpCancelled, preferPipe: false);
        await Assert.ThrowsAsync<OperationCanceledException>(() => callerCancel.GetStatusAsync(cts.Token));
        Assert.Equal(3, pipeOk.Calls);
    }

    [Fact]
    public async Task NamedPipeTrayClientApi_RoundTripsWithNamedPipeManagementServer()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string instanceId = $"tray-pipe-{Guid.NewGuid():N}"[..24];
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        string ownerSid = current.User?.Value ?? "S-1-5-18";

        NamedPipeServerOptions options = new()
        {
            Role = TunnelRole.Client,
            InstanceId = instanceId,
            PortableMode = true,
            PortableOwnerSid = ownerSid,
            MaxConcurrentInstances = 2
        };

        StubDispatcher dispatcher = new(CreateStatus(instanceId), [CreateRoute("m1", "127.0.0.1:14331")]);
        IWindowsRoleResolver resolver = new FixedWindowsRoleResolver(new AuthIdentity(ownerSid, current.Name, ManagementRole.Operator, true));

        await using NamedPipeManagementServer server = new(options, resolver, dispatcher);
        await server.StartAsync();

        NamedPipeTrayClientApi pipeClient = new(instanceId, TimeSpan.FromSeconds(5));
        StatusDto status = await pipeClient.GetStatusAsync();
        IReadOnlyList<RouteSummaryDto> routes = await pipeClient.ListRoutesAsync();

        Assert.Equal(instanceId, status.InstanceId);
        Assert.Single(routes);
        Assert.Equal("m1", routes[0].Id);
        Assert.Equal("127.0.0.1:14331", routes[0].LocalEndpoint);
    }

    private static StatusDto CreateStatus(string instanceId = "default") =>
        new(
            Role: TunnelRole.Client,
            Version: "2.0.0",
            InstanceId: instanceId,
            Revision: 1,
            ServiceState: ServiceState.Running,
            Readiness: ReadinessState.Ready,
            ManagementHealthy: true,
            AuditHealthy: true,
            LoggingHealthy: true,
            StartedAt: DateTimeOffset.UtcNow.AddMinutes(-1),
            ObservedAt: DateTimeOffset.UtcNow,
            ActiveSessions: 2,
            PendingSessions: 0,
            BytesUp: 100,
            BytesDown: 200,
            Features: new FeaturesConfig(Tray: true, ConnectionStrings: true),
            CanMutate: false);

    private static RouteSummaryDto CreateRoute(string id, string localEndpoint) =>
        new(
            Id: id,
            Label: $"Mapping {id}",
            Environment: RouteEnvironment.Dev,
            Enabled: true,
            ListenerState: ListenerState.Bound,
            Reachability: ReachabilityState.Reachable,
            LastCheckedAt: DateTimeOffset.UtcNow,
            ActiveSessions: 1,
            LocalEndpoint: localEndpoint,
            LastErrorCode: null,
            SqlExpectedServerName: "sql.internal.example");

    private static HttpResponseMessage JsonResponse<T>(HttpStatusCode statusCode, T payload)
    {
        string json = JsonSerializer.Serialize(payload, TunnelJsonOptions.Default);
        return new HttpResponseMessage(statusCode)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private sealed class StubTrayApi : ITrayClientApi
    {
        public int Calls { get; private set; }

        public StatusDto StatusResult { get; init; } = CreateStatus();

        public IReadOnlyList<RouteSummaryDto> RoutesResult { get; init; } = [];

        public Exception? Exception { get; init; }

        public Task<StatusDto> GetStatusAsync(CancellationToken cancellationToken = default)
        {
            Calls++;
            if (Exception is not null)
            {
                throw Exception;
            }

            return Task.FromResult(StatusResult);
        }

        public Task<IReadOnlyList<RouteSummaryDto>> ListRoutesAsync(CancellationToken cancellationToken = default)
        {
            Calls++;
            if (Exception is not null)
            {
                throw Exception;
            }

            return Task.FromResult(RoutesResult);
        }
    }

    private sealed class FixedWindowsRoleResolver(AuthIdentity identity) : IWindowsRoleResolver
    {
        public RoleResolutionResult Resolve(System.Security.Claims.ClaimsPrincipal? principal) =>
            new(ResolvedManagementRole.Operator, identity);

        public RoleResolutionResult ResolveCurrentWindowsIdentity() =>
            new(ResolvedManagementRole.Operator, identity);
    }

    private sealed class StubDispatcher(StatusDto status, IReadOnlyList<RouteSummaryDto> routes) : IManagementCommandDispatcher
    {
        public Task<ManagementCommandResponse> DispatchAsync(
            ManagementCommandRequest request,
            AuthIdentity caller,
            CancellationToken cancellationToken)
        {
            Guid correlationId = Guid.NewGuid();
            object? body = request.Operation switch
            {
                OperationIds.GetStatus => status,
                OperationIds.ListRoutes => new RoutePageDto(routes, null),
                _ => null
            };

            return Task.FromResult(new ManagementCommandResponse(
                body is null ? 404 : 200,
                body,
                null,
                correlationId));
        }
    }
}
