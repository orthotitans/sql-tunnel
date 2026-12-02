namespace SqlTunnel.Management.Auth;

using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Endpoints;
using SqlTunnel.Management.Hosting;

public sealed record ManagementSecurityOptions
{
    public const int DefaultMaxRequestBodyBytes = 1024 * 1024;
    public const int DefaultMaxMutatingRequestsPerMinute = 10;

    public string BindAddress { get; init; } = "127.0.0.1";

    public int Port { get; init; } = 8787;

    public long MaxRequestBodyBytes { get; init; } = DefaultMaxRequestBodyBytes;

    public int MaxMutatingRequestsPerMinute { get; init; } = DefaultMaxMutatingRequestsPerMinute;

    public TimeSpan RateLimitWindow { get; init; } = TimeSpan.FromMinutes(1);

    public bool UseHttps { get; init; }

    public bool AllowNullRemoteIpForTests { get; init; }

    public static ManagementSecurityOptions FromConfig(
        ManagementConfig config,
        bool useHttps = false,
        bool allowNullRemoteIpForTests = false)
    {
        ArgumentNullException.ThrowIfNull(config);
        return new ManagementSecurityOptions
        {
            BindAddress = config.BindAddress,
            Port = config.Port,
            UseHttps = useHttps,
            AllowNullRemoteIpForTests = allowNullRemoteIpForTests
        };
    }

    public string GetExpectedHostHeader()
    {
        if (Port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(Port), Port, "Management port must be between 1 and 65535.");
        }

        return BindAddress switch
        {
            "127.0.0.1" => $"127.0.0.1:{Port}",
            "::1" => $"[::1]:{Port}",
            _ => throw new ArgumentException("Management bindAddress must be '127.0.0.1' or '::1'.", nameof(BindAddress))
        };
    }

    public string GetExpectedOriginHeader()
    {
        string scheme = UseHttps ? "https" : "http";
        return $"{scheme}://{GetExpectedHostHeader()}";
    }
}

public static class ManagementHttpContextExtensions
{
    internal const string IdentityItemKey = "SqlTunnel.Management.AuthIdentity";
    internal const string CorrelationIdItemKey = "SqlTunnel.Management.CorrelationId";

    public static AuthIdentity? GetManagementIdentity(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(IdentityItemKey, out object? value) && value is AuthIdentity identity
            ? identity
            : null;
    }

    public static Guid GetManagementCorrelationId(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(CorrelationIdItemKey, out object? value) && value is Guid correlationId
            ? correlationId
            : Guid.Empty;
    }
}

public sealed class SlidingWindowWriteRateLimiter
{
    public const int DefaultMaxActors = 1024;

    private readonly IClock _clock;
    private readonly int _maxRequests;
    private readonly long _windowTicks;
    private readonly int _maxActors;
    private readonly Dictionary<string, LinkedListNode<ActorWindow>> _actors;
    private readonly LinkedList<ActorWindow> _lruList = new();
    private readonly Lock _gate = new();
    private long _lastPruneTicks;

    public SlidingWindowWriteRateLimiter(
        IClock clock,
        int maxRequests,
        TimeSpan window,
        int maxActors = DefaultMaxActors)
    {
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxRequests, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(window, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxActors, 0);

        _clock = clock;
        _maxRequests = maxRequests;
        _windowTicks = window.Ticks;
        _maxActors = maxActors;
        _actors = new Dictionary<string, LinkedListNode<ActorWindow>>(Math.Min(maxActors, 64), StringComparer.Ordinal);
        _lastPruneTicks = clock.UtcNow.UtcTicks;
    }

    public int TrackedActorCount
    {
        get
        {
            lock (_gate)
            {
                return _actors.Count;
            }
        }
    }

    public bool TryAcquire(out int retryAfterSeconds) =>
        TryAcquire("__global__", out retryAfterSeconds);

    public bool TryAcquire(string actorSid, out int retryAfterSeconds)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSid);

        string normalizedSid = actorSid.Trim().ToUpperInvariant();
        long nowTicks = _clock.UtcNow.UtcTicks;
        long cutoffTicks = nowTicks - _windowTicks;

        lock (_gate)
        {
            if (_actors.Count > 0 &&
                (nowTicks - _lastPruneTicks >= _windowTicks || _actors.Count >= _maxActors))
            {
                PruneExpiredActorsLocked(cutoffTicks);
                _lastPruneTicks = nowTicks;
            }

            if (_actors.TryGetValue(normalizedSid, out LinkedListNode<ActorWindow>? existingNode))
            {
                _lruList.Remove(existingNode);
                _lruList.AddFirst(existingNode);

                ActorWindow window = existingNode.Value;
                window.LastActivityTicks = nowTicks;

                while (window.Timestamps.Count > 0 && window.Timestamps.Peek() <= cutoffTicks)
                {
                    window.Timestamps.Dequeue();
                }

                if (window.Timestamps.Count >= _maxRequests)
                {
                    long oldestTicks = window.Timestamps.Peek();
                    long remainingTicks = Math.Max(TimeSpan.TicksPerSecond, (oldestTicks + _windowTicks) - nowTicks);
                    retryAfterSeconds = (int)Math.Ceiling((double)remainingTicks / TimeSpan.TicksPerSecond);
                    return false;
                }

                window.Timestamps.Enqueue(nowTicks);
                retryAfterSeconds = 0;
                return true;
            }

            if (_actors.Count >= _maxActors && _lruList.Last is LinkedListNode<ActorWindow> lruNode)
            {
                _lruList.RemoveLast();
                _actors.Remove(lruNode.Value.ActorSid);
            }

            var created = new ActorWindow(normalizedSid, nowTicks);
            created.Timestamps.Enqueue(nowTicks);
            var createdNode = new LinkedListNode<ActorWindow>(created);
            _lruList.AddFirst(createdNode);
            _actors.Add(normalizedSid, createdNode);

            retryAfterSeconds = 0;
            return true;
        }
    }

    private void PruneExpiredActorsLocked(long cutoffTicks)
    {
        while (_lruList.Last is LinkedListNode<ActorWindow> tail && tail.Value.LastActivityTicks <= cutoffTicks)
        {
            _lruList.RemoveLast();
            _actors.Remove(tail.Value.ActorSid);
        }
    }

    private sealed class ActorWindow(string actorSid, long lastActivityTicks)
    {
        public string ActorSid { get; } = actorSid;

        public long LastActivityTicks { get; set; } = lastActivityTicks;

        public Queue<long> Timestamps { get; } = new();
    }
}

public sealed class ManagementSecurityMiddleware
{
    public const string ContentSecurityPolicyValue =
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

    public const string CsrfHeaderName = "X-CSRF-Token";
    public const string CorrelationIdHeaderName = "X-Correlation-Id";
    public const string ConfirmProductionHeaderName = "X-Confirm-Production";

    private readonly RequestDelegate _next;
    private readonly ManagementSecurityOptions _options;
    private readonly Func<HttpContext, AuthIdentity?> _resolveIdentity;
    private readonly Func<string?, AuthIdentity, bool> _validateCsrf;
    private readonly bool _emitNegotiateChallenge;
    private readonly SlidingWindowWriteRateLimiter _writeRateLimiter;
    private readonly string _expectedHost;
    private readonly string _expectedOrigin;

    public ManagementSecurityMiddleware(
        RequestDelegate next,
        ManagementSecurityOptions options,
        IWindowsRoleResolver roleResolver,
        CsrfTokenService csrfTokenService,
        IClock? clock = null)
        : this(
            next,
            options ?? throw new ArgumentNullException(nameof(options)),
            CreateRoleIdentityResolver(roleResolver),
            CreateCsrfValidator(csrfTokenService),
            emitNegotiateChallenge: true,
            clock)
    {
    }

    [ActivatorUtilitiesConstructor]
    public ManagementSecurityMiddleware(
        RequestDelegate next,
        ManagementHostOptions hostOptions,
        IManagementIdentityResolver identityResolver,
        ICsrfTokenIssuer csrfTokenIssuer,
        IClock? clock = null)
        : this(
            next,
            ManagementSecurityOptions.FromConfig(
                (hostOptions ?? throw new ArgumentNullException(nameof(hostOptions))).ManagementConfig,
                useHttps: false,
                allowNullRemoteIpForTests: hostOptions.UseTestServer),
            CreateHostIdentityResolver(identityResolver, hostOptions.ManagementConfig),
            CreateIssuerValidator(csrfTokenIssuer),
            emitNegotiateChallenge: hostOptions.EnableNegotiateAuthentication,
            clock)
    {
    }

    private ManagementSecurityMiddleware(
        RequestDelegate next,
        ManagementSecurityOptions options,
        Func<HttpContext, AuthIdentity?> resolveIdentity,
        Func<string?, AuthIdentity, bool> validateCsrf,
        bool emitNegotiateChallenge,
        IClock? clock)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(options);

        _next = next;
        _options = options;
        _resolveIdentity = resolveIdentity;
        _validateCsrf = validateCsrf;
        _emitNegotiateChallenge = emitNegotiateChallenge;
        _expectedHost = options.GetExpectedHostHeader();
        _expectedOrigin = options.GetExpectedOriginHeader();
        _writeRateLimiter = new SlidingWindowWriteRateLimiter(
            clock ?? SystemClock.Instance,
            options.MaxMutatingRequestsPerMinute,
            options.RateLimitWindow);
    }

    private static Func<HttpContext, AuthIdentity?> CreateRoleIdentityResolver(IWindowsRoleResolver roleResolver)
    {
        ArgumentNullException.ThrowIfNull(roleResolver);
        return context =>
        {
            RoleResolutionResult resolution = roleResolver.Resolve(context.User);
            return resolution.IsAuthorized ? resolution.Identity : null;
        };
    }

    private static Func<HttpContext, AuthIdentity?> CreateHostIdentityResolver(
        IManagementIdentityResolver identityResolver,
        ManagementConfig config)
    {
        ArgumentNullException.ThrowIfNull(identityResolver);
        return context => identityResolver.ResolveCaller(context, config);
    }

    private static Func<string?, AuthIdentity, bool> CreateCsrfValidator(CsrfTokenService csrfTokenService)
    {
        ArgumentNullException.ThrowIfNull(csrfTokenService);
        return (token, identity) => csrfTokenService.ValidateToken(token, identity.ActorSid).IsValid;
    }

    private static Func<string?, AuthIdentity, bool> CreateIssuerValidator(ICsrfTokenIssuer csrfTokenIssuer)
    {
        ArgumentNullException.ThrowIfNull(csrfTokenIssuer);
        return (token, identity) => csrfTokenIssuer.ValidateToken(identity, token);
    }

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        Guid correlationId = Guid.NewGuid();
        context.Items[ManagementHttpContextExtensions.CorrelationIdItemKey] = correlationId;

        ApplySecurityHeaders(context.Response, correlationId);
        context.Response.OnStarting(static state =>
        {
            (HttpContext ctx, Guid corrId) = ((HttpContext, Guid))state;
            ApplySecurityHeaders(ctx.Response, corrId);
            return Task.CompletedTask;
        }, (context, correlationId));

        if (!IsLoopbackRemoteIp(context.Connection.RemoteIpAddress))
        {
            await WriteProblemAsync(
                context,
                correlationId,
                ErrorCatalog.ToProblem(
                    ErrorCode.AccessDenied,
                    correlationId,
                    "Management interface is restricted to local loopback connections."),
                context.RequestAborted);
            return;
        }

        if (!ValidateHostHeader(context.Request.Headers.Host, out TunnelProblem? hostProblem, correlationId))
        {
            await WriteProblemAsync(context, correlationId, hostProblem!, context.RequestAborted);
            return;
        }

        if (context.User?.Identity?.IsAuthenticated != true)
        {
            if (_emitNegotiateChallenge && !context.Response.Headers.ContainsKey("WWW-Authenticate"))
            {
                context.Response.Headers["WWW-Authenticate"] = "Negotiate";
            }

            await WriteProblemAsync(
                context,
                correlationId,
                ErrorCatalog.ToProblem(ErrorCode.AuthRequired, correlationId),
                context.RequestAborted);
            return;
        }

        AuthIdentity? identity = _resolveIdentity(context);
        if (identity is null)
        {
            await WriteProblemAsync(
                context,
                correlationId,
                ErrorCatalog.ToProblem(
                    ErrorCode.AccessDenied,
                    correlationId,
                    "Caller identity is not authorized for management access."),
                context.RequestAborted);
            return;
        }

        context.Items[ManagementHttpContextExtensions.IdentityItemKey] = identity;

        RequiredRoleAttribute? requiredRole = context.GetEndpoint()?.Metadata.GetMetadata<RequiredRoleAttribute>();
        if (requiredRole is not null &&
            !OperationAuthorizationCatalog.IsAuthorizedForRole(identity.Role, requiredRole.Role))
        {
            await WriteProblemAsync(
                context,
                correlationId,
                ErrorCatalog.ToProblem(
                    ErrorCode.AccessDenied,
                    correlationId,
                    "Administrator privileges are required for this operation."),
                context.RequestAborted);
            return;
        }

        if (IsMutatingMethod(context.Request.Method))
        {
            if (!ValidateOriginHeaders(context.Request.Headers))
            {
                await WriteProblemAsync(
                    context,
                    correlationId,
                    ErrorCatalog.ToProblem(
                        ErrorCode.OriginDenied,
                        correlationId,
                        "Request origin is missing or does not match the trusted local management origin."),
                    context.RequestAborted);
                return;
            }

            if (!ValidateCsrfHeader(context.Request.Headers, identity))
            {
                await WriteProblemAsync(
                    context,
                    correlationId,
                    ErrorCatalog.ToProblem(
                        ErrorCode.AccessDenied,
                        correlationId,
                        "CSRF_INVALID: Anti-CSRF token is missing, expired, or invalid for the caller identity."),
                    context.RequestAborted);
                return;
            }

            if (IsPayloadTooLarge(context.Request.ContentLength))
            {
                await WritePayloadTooLargeAsync(context, correlationId, context.RequestAborted);
                return;
            }

            if (!_writeRateLimiter.TryAcquire(identity.ActorSid, out int retryAfterSeconds))
            {
                context.Response.Headers["Retry-After"] = retryAfterSeconds.ToString(CultureInfo.InvariantCulture);
                await WriteProblemAsync(
                    context,
                    correlationId,
                    ErrorCatalog.ToProblem(
                        ErrorCode.RateLimited,
                        correlationId,
                        $"Mutation rate limit exceeded. Retry after {retryAfterSeconds} seconds."),
                    context.RequestAborted);
                return;
            }
        }
        else if (IsPayloadTooLarge(context.Request.ContentLength))
        {
            await WritePayloadTooLargeAsync(context, correlationId, context.RequestAborted);
            return;
        }

        IHttpMaxRequestBodySizeFeature? maxBodyFeature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (maxBodyFeature is not null && !maxBodyFeature.IsReadOnly)
        {
            maxBodyFeature.MaxRequestBodySize = _options.MaxRequestBodyBytes;
        }

        Stream originalBody = context.Request.Body;
        using BoundedRequestBodyStream boundedBody = new(originalBody, _options.MaxRequestBodyBytes);
        context.Request.Body = boundedBody;

        try
        {
            await _next(context);
            if (!context.Response.HasStarted)
            {
                ApplySecurityHeaders(context.Response, correlationId);
            }
        }
        catch (PayloadTooLargeException) when (!context.Response.HasStarted)
        {
            await WritePayloadTooLargeAsync(context, correlationId, context.RequestAborted);
        }
        catch (BadHttpRequestException ex) when (
            ex.StatusCode == StatusCodes.Status413PayloadTooLarge && !context.Response.HasStarted)
        {
            await WritePayloadTooLargeAsync(context, correlationId, context.RequestAborted);
        }
        finally
        {
            context.Request.Body = originalBody;
        }
    }

    private bool IsLoopbackRemoteIp(IPAddress? remoteIp)
    {
        if (remoteIp is null)
        {
            return _options.AllowNullRemoteIpForTests;
        }

        IPAddress normalized = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;
        return normalized.Equals(IPAddress.Loopback) || normalized.Equals(IPAddress.IPv6Loopback);
    }

    private bool ValidateHostHeader(StringValues hostValues, out TunnelProblem? problem, Guid correlationId)
    {
        if (hostValues.Count != 1 || string.IsNullOrWhiteSpace(hostValues[0]))
        {
            problem = ErrorCatalog.ToProblem(
                ErrorCode.InvalidRequest,
                correlationId,
                "A single valid Host header is required.");
            return false;
        }

        if (!string.Equals(hostValues[0], _expectedHost, StringComparison.Ordinal))
        {
            problem = ErrorCatalog.ToProblem(
                ErrorCode.OriginDenied,
                correlationId,
                "Host header does not match the configured local management listener.");
            return false;
        }

        problem = null;
        return true;
    }

    private bool ValidateOriginHeaders(IHeaderDictionary headers)
    {
        StringValues originValues = headers.Origin;
        if (originValues.Count != 1 || string.IsNullOrWhiteSpace(originValues[0]))
        {
            return false;
        }

        if (!string.Equals(originValues[0], _expectedOrigin, StringComparison.Ordinal))
        {
            return false;
        }

        if (headers.TryGetValue("Sec-Fetch-Site", out StringValues fetchSiteValues))
        {
            if (fetchSiteValues.Count != 1)
            {
                return false;
            }

            string? fetchSite = fetchSiteValues[0];
            if (!string.Equals(fetchSite, "same-origin", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(fetchSite, "none", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private bool ValidateCsrfHeader(IHeaderDictionary headers, AuthIdentity identity)
    {
        if (!headers.TryGetValue(CsrfHeaderName, out StringValues csrfValues) ||
            csrfValues.Count != 1)
        {
            return false;
        }

        return _validateCsrf(csrfValues[0], identity);
    }

    private bool IsPayloadTooLarge(long? contentLength) =>
        contentLength.HasValue && contentLength.Value > _options.MaxRequestBodyBytes;

    private static bool IsMutatingMethod(string method) =>
        !HttpMethods.IsGet(method) &&
        !HttpMethods.IsHead(method) &&
        !HttpMethods.IsOptions(method);

    internal static void ApplySecurityHeaders(HttpResponse response, Guid correlationId)
    {
        List<string>? corsHeadersToRemove = null;
        foreach (string headerName in response.Headers.Keys)
        {
            if (headerName.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase))
            {
                corsHeadersToRemove ??= [];
                corsHeadersToRemove.Add(headerName);
            }
        }

        if (corsHeadersToRemove is not null)
        {
            foreach (string headerName in corsHeadersToRemove)
            {
                response.Headers.Remove(headerName);
            }
        }

        response.Headers["Cache-Control"] = "no-store";
        response.Headers["Content-Security-Policy"] = ContentSecurityPolicyValue;
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers["X-Frame-Options"] = "DENY";
        response.Headers[CorrelationIdHeaderName] = correlationId.ToString("D");
    }

    private Task WritePayloadTooLargeAsync(HttpContext context, Guid correlationId, CancellationToken cancellationToken)
    {
        TunnelProblem problem = ErrorCatalog.ToProblem(
            ErrorCode.InvalidRequest,
            correlationId,
            $"PAYLOAD_TOO_LARGE: Request body exceeds maximum size of {_options.MaxRequestBodyBytes} bytes.") with
        {
            Status = StatusCodes.Status413PayloadTooLarge
        };

        return WriteProblemAsync(context, correlationId, problem, cancellationToken);
    }

    internal static Task WriteProblemAsync(HttpContext context, TunnelProblem problem)
    {
        Guid correlationId = context.GetManagementCorrelationId();
        if (correlationId == Guid.Empty)
        {
            correlationId = problem.CorrelationId;
        }

        return WriteProblemAsync(context, correlationId, problem, context.RequestAborted);
    }

    private static async Task WriteProblemAsync(
        HttpContext context,
        Guid correlationId,
        TunnelProblem problem,
        CancellationToken cancellationToken)
    {
        ApplySecurityHeaders(context.Response, correlationId);
        context.Response.StatusCode = problem.Status;
        context.Response.ContentType = "application/problem+json; charset=utf-8";

        string json = JsonSerializer.Serialize(problem, ManagementJsonOptions.Default);
        await context.Response.WriteAsync(json, cancellationToken);
    }

    private sealed class PayloadTooLargeException : IOException
    {
    }

    private sealed class BoundedRequestBodyStream(Stream inner, long maxBytes) : Stream
    {
        private long _totalRead;

        public override bool CanRead => inner.CanRead;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => _totalRead;
            set => throw new NotSupportedException();
        }

        public override void Flush() => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = inner.Read(buffer, offset, count);
            AccountAndValidate(read);
            return read;
        }

        public override int Read(Span<byte> buffer)
        {
            int read = inner.Read(buffer);
            AccountAndValidate(read);
            return read;
        }

        public override async Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
        {
            int read = await inner.ReadAsync(buffer.AsMemory(offset, count), cancellationToken);
            AccountAndValidate(read);
            return read;
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            int read = await inner.ReadAsync(buffer, cancellationToken);
            AccountAndValidate(read);
            return read;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        private void AccountAndValidate(int bytesRead)
        {
            if (bytesRead <= 0)
            {
                return;
            }

            _totalRead += bytesRead;
            if (_totalRead > maxBytes)
            {
                throw new PayloadTooLargeException();
            }
        }
    }
}
