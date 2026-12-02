namespace SqlTunnel.Management.Endpoints;

using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.ImportExport;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Hosting;

public sealed partial class ManagementCommandDispatcher : IManagementCommandDispatcher, IDisposable
{
    public const int MaxExportBytes = 10 * 1024 * 1024;
    private static readonly TimeSpan ProbeCooldown = TimeSpan.FromSeconds(10);

    private readonly IClock _clock;
    private readonly IConfigStore _configStore;
    private readonly IConfigValidator _configValidator;
    private readonly IPolicyStore _policyStore;
    private readonly IRouteRegistry _routeRegistry;
    private readonly ISessionRegistry _sessionRegistry;
    private readonly ICertificateInventory _certificateInventory;
    private readonly ILogEventStore _logEventStore;
    private readonly IAuditSink _auditSink;
    private readonly IDiagnosticProbe _diagnosticProbe;
    private readonly IServiceLifecycleController _lifecycleController;
    private readonly ICsrfTokenIssuer _csrfTokenIssuer;
    private readonly ConfigValidationContext? _validationContext;
    private readonly ILogger<ManagementCommandDispatcher> _logger;
    private readonly ManagementCursorPaginator _paginator;
    private readonly ProfileImportExportService _importExportService;
    private readonly SemaphoreSlim _configWriteLock = new(1, 1);
    private readonly ConcurrentDictionary<string, RouteProbeGate> _probeGates = new(StringComparer.Ordinal);

    public ManagementCommandDispatcher(
        IClock clock,
        IConfigStore configStore,
        IConfigValidator configValidator,
        IPolicyStore policyStore,
        IRouteRegistry routeRegistry,
        ISessionRegistry sessionRegistry,
        ICertificateInventory certificateInventory,
        ILogEventStore logEventStore,
        IAuditSink auditSink,
        IDiagnosticProbe diagnosticProbe,
        IServiceLifecycleController lifecycleController,
        ICsrfTokenIssuer csrfTokenIssuer,
        ConfigValidationContext? validationContext = null,
        ILogger<ManagementCommandDispatcher>? logger = null,
        byte[]? cursorHmacKey = null,
        ProfileImportExportService? importExportService = null)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _configStore = configStore ?? throw new ArgumentNullException(nameof(configStore));
        _configValidator = configValidator ?? throw new ArgumentNullException(nameof(configValidator));
        _policyStore = policyStore ?? throw new ArgumentNullException(nameof(policyStore));
        _routeRegistry = routeRegistry ?? throw new ArgumentNullException(nameof(routeRegistry));
        _sessionRegistry = sessionRegistry ?? throw new ArgumentNullException(nameof(sessionRegistry));
        _certificateInventory = certificateInventory ?? throw new ArgumentNullException(nameof(certificateInventory));
        _logEventStore = logEventStore ?? throw new ArgumentNullException(nameof(logEventStore));
        _auditSink = auditSink ?? throw new ArgumentNullException(nameof(auditSink));
        _diagnosticProbe = diagnosticProbe ?? throw new ArgumentNullException(nameof(diagnosticProbe));
        _lifecycleController = lifecycleController ?? throw new ArgumentNullException(nameof(lifecycleController));
        _csrfTokenIssuer = csrfTokenIssuer ?? throw new ArgumentNullException(nameof(csrfTokenIssuer));
        _validationContext = validationContext;
        _logger = logger ?? NullLogger<ManagementCommandDispatcher>.Instance;
        _paginator = new ManagementCursorPaginator(_clock, cursorHmacKey);
        _importExportService = importExportService ?? new ProfileImportExportService(_configValidator, _certificateInventory);
    }

    public async Task<ManagementCommandResponse> DispatchAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        CancellationToken cancellationToken)
    {
        Guid correlationId = ManagementCorrelationContext.CurrentOrNew();

        if (request is null)
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, "Command request is required.");
        }

        if (caller is null || string.IsNullOrWhiteSpace(caller.ActorSid))
        {
            return ProblemResponse(ErrorCode.AuthRequired, correlationId);
        }

        if (request.Version != NamedPipeConstants.ProtocolVersion)
        {
            return ProblemResponse(
                ErrorCode.InvalidRequest,
                correlationId,
                $"Unsupported management protocol version '{request.Version}'.");
        }

        if (string.IsNullOrWhiteSpace(request.Operation) ||
            !OperationAuthorizationCatalog.TryGetPolicy(request.Operation, out OperationPolicy? spec) ||
            spec is null)
        {
            return ProblemResponse(
                ErrorCode.InvalidRequest,
                correlationId,
                $"Unknown management operation '{request.Operation}'.");
        }

        if (!OperationAuthorizationCatalog.IsAuthorizedForRole(caller.Role, spec.RequiredRole))
        {
            return ProblemResponse(
                ErrorCode.AccessDenied,
                correlationId,
                $"Operation '{spec.OperationId}' requires '{spec.RequiredRole}' role.");
        }

        FeaturesConfig effectiveFeatures = GetEffectiveFeatures();
        if (!spec.IsFeatureEnabled(effectiveFeatures))
        {
            return ProblemResponse(
                ErrorCode.FeatureDisabled,
                correlationId,
                $"Feature '{spec.RequiredFeature}' is disabled.");
        }

        TimeSpan timeout = TimeSpan.FromSeconds(
            spec.IsMutationOrProbe
                ? NamedPipeConstants.MutationOrProbeDeadlineSeconds
                : NamedPipeConstants.ReadCommandDeadlineSeconds);

        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        try
        {
            return spec.OperationId switch
            {
                OperationIds.GetStatus => HandleGetStatus(correlationId),
                OperationIds.GetCsrf => HandleGetCsrf(caller, correlationId),
                OperationIds.GetConfigSummary => HandleGetConfigSummary(correlationId),
                OperationIds.GetConfig => await HandleGetConfigAsync(caller, correlationId, linkedCts.Token),
                OperationIds.PutConfig => await HandlePutConfigAsync(request, caller, effectiveFeatures, correlationId, linkedCts.Token),
                OperationIds.ValidateConfig => await HandleValidateConfigAsync(request, caller, correlationId, linkedCts.Token),
                OperationIds.ListRoutes => HandleListRoutes(request, caller, correlationId),
                OperationIds.TestRoute => await HandleTestRouteAsync(request, caller, correlationId, linkedCts.Token),
                OperationIds.DrainRoute => await HandleDrainRouteAsync(request, caller, correlationId, linkedCts.Token),
                OperationIds.ListSessions => HandleListSessions(request, caller, correlationId),
                OperationIds.TerminateSession => await HandleTerminateSessionAsync(request, caller, correlationId, linkedCts.Token),
                OperationIds.ListCertificates => await HandleListCertificatesAsync(request, caller, correlationId, linkedCts.Token),
                OperationIds.ListLogs => HandleListLogs(request, caller, correlationId),
                OperationIds.PreviewImport => await HandlePreviewImportAsync(request, caller, correlationId, linkedCts.Token),
                OperationIds.ExportProfiles => await HandleExportProfilesAsync(caller, correlationId, linkedCts.Token),
                OperationIds.ExportSupport => await HandleExportSupportAsync(caller, correlationId, linkedCts.Token),
                OperationIds.ExportAudit => await HandleExportAuditAsync(caller, correlationId, linkedCts.Token),
                _ => ProblemResponse(ErrorCode.InvalidRequest, correlationId)
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return ProblemResponse(ErrorCode.InternalError, correlationId, "Management operation timed out.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled error in management operation {Operation} ({CorrelationId}).", spec.OperationId, correlationId);
            return ProblemResponse(ErrorCode.InternalError, correlationId);
        }
    }

    private ManagementCommandResponse HandleGetStatus(Guid correlationId)
    {
        StatusSnapshot status = _lifecycleController.GetStatus();
        StatusDto dto = MapStatus(status);
        return JsonResponse(200, dto, correlationId);
    }

    private ManagementCommandResponse HandleGetCsrf(AuthIdentity caller, Guid correlationId)
    {
        string token = _csrfTokenIssuer.IssueToken(caller);
        return JsonResponse(200, new CsrfDto(token), correlationId);
    }

    private ManagementCommandResponse HandleGetConfigSummary(Guid correlationId)
    {
        TunnelConfig? config = GetCurrentConfig();
        if (config is null)
        {
            return ProblemResponse(ErrorCode.InternalError, correlationId, "Configuration is not loaded.");
        }

        IReadOnlyList<RouteSummaryDto> routes = GetOrderedRouteSummaries(config.Role);
        var dto = new ConfigSummaryDto(
            config.Role,
            GetCurrentRevision(config),
            GetEffectiveFeatures(),
            routes);
        return JsonResponse(200, dto, correlationId);
    }

    private async Task<ManagementCommandResponse> HandleGetConfigAsync(
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        TunnelConfig? config = GetCurrentConfig();
        if (config is null)
        {
            return ProblemResponse(ErrorCode.InternalError, correlationId, "Configuration is not loaded.");
        }

        await TryRecordAuditAsync(
            correlationId,
            caller.ActorSid,
            OperationIds.GetConfig,
            config.InstanceId,
            "completed",
            GetCurrentRevision(config),
            null,
            null,
            failClosedOnUnhealthy: false,
            cancellationToken);

        return JsonResponse(200, config, correlationId, FormatEtag(GetCurrentRevision(config)));
    }

    private async Task<ManagementCommandResponse> HandlePutConfigAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        FeaturesConfig effectiveFeatures,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.ExpectedRevision))
        {
            return ProblemResponse(ErrorCode.PreconditionRequired, correlationId);
        }

        if (!TryParseQuotedRevision(request.ExpectedRevision, out long expectedRevision))
        {
            return ProblemResponse(
                ErrorCode.InvalidRequest,
                correlationId,
                "Expected revision / If-Match must be a quoted positive integer (e.g. \"1\").");
        }

        if (!TryGetJsonObjectBytes(request.Body, out byte[]? jsonBytes, out string? bodyError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, bodyError);
        }

        TunnelRole expectedRole = _lifecycleController.GetStatus().Role;
        ConfigValidationContext validationContext = GetValidationContext();
        ConfigValidationResult validation = _configValidator.ValidateJson(
            jsonBytes!,
            expectedRole,
            out TunnelConfig? candidate,
            validationContext);

        if (!validation.IsValid || candidate is null)
        {
            return ProblemResponse(
                validation.ErrorCode ?? ErrorCode.InvalidConfig,
                correlationId,
                "Configuration candidate failed validation.",
                validation.FieldErrors);
        }

        if (!_auditSink.IsHealthy)
        {
            return ProblemResponse(ErrorCode.AuditUnavailable, correlationId);
        }

        await _configWriteLock.WaitAsync(cancellationToken);
        try
        {
            TunnelConfig? currentConfig = GetCurrentConfig();
            long currentRevision = currentConfig is not null
                ? GetCurrentRevision(currentConfig)
                : _configStore.CurrentRevision;

            if (expectedRevision != currentRevision || candidate.Revision != currentRevision)
            {
                return ProblemResponse(
                    ErrorCode.RevisionMismatch,
                    correlationId,
                    $"Revision mismatch: expected {expectedRevision} / body {candidate.Revision}, current is {currentRevision}.");
            }

            if (effectiveFeatures.ProductionProtection &&
                currentConfig is not null &&
                TouchesProtectedRoute(currentConfig, candidate) &&
                !request.ConfirmProduction)
            {
                return ProblemResponse(
                    ErrorCode.PreconditionRequired,
                    correlationId,
                    "Explicit production confirmation is required when modifying protected routes.");
            }

            TunnelProblem? intentProblem = await TryRecordAuditAsync(
                correlationId,
                caller.ActorSid,
                $"{OperationIds.PutConfig}:intent",
                candidate.InstanceId,
                "accepted",
                currentRevision,
                null,
                null,
                failClosedOnUnhealthy: true,
                cancellationToken);

            if (intentProblem is not null)
            {
                return ProblemResponse(intentProblem);
            }

            ConfigCommitOutcome outcome = await _configStore.CommitAsync(
                candidate,
                expectedRevision,
                caller.ActorSid,
                request.ConfirmProduction,
                cancellationToken);

            if (!outcome.Succeeded || outcome.CommittedConfig is null)
            {
                ErrorCode failureCode = outcome.ErrorCode ?? ErrorCode.Conflict;
                await TryRecordAuditAsync(
                    correlationId,
                    caller.ActorSid,
                    $"{OperationIds.PutConfig}:outcome",
                    candidate.InstanceId,
                    "failed",
                    outcome.Revision,
                    failureCode,
                    outcome.Detail,
                    failClosedOnUnhealthy: false,
                    cancellationToken);

                return ProblemResponse(failureCode, correlationId, outcome.Detail, outcome.FieldErrors);
            }

            TunnelProblem? outcomeProblem = await TryRecordAuditAsync(
                correlationId,
                caller.ActorSid,
                $"{OperationIds.PutConfig}:outcome",
                outcome.CommittedConfig.InstanceId,
                "completed",
                outcome.Revision,
                null,
                null,
                failClosedOnUnhealthy: true,
                cancellationToken);

            if (outcomeProblem is not null)
            {
                return ProblemResponse(outcomeProblem);
            }

            return JsonResponse(200, outcome.CommittedConfig, correlationId, FormatEtag(outcome.Revision));
        }
        finally
        {
            _configWriteLock.Release();
        }
    }

    private async Task<ManagementCommandResponse> HandleValidateConfigAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        if (!TryGetJsonObjectBytes(request.Body, out byte[]? jsonBytes, out string? bodyError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, bodyError);
        }

        TunnelRole expectedRole = _lifecycleController.GetStatus().Role;
        ConfigValidationResult validation = _configValidator.ValidateJson(
            jsonBytes!,
            expectedRole,
            out TunnelConfig? candidate,
            GetValidationContext());

        ImportPreviewDto dto = validation.IsValid && candidate is not null
            ? new ImportPreviewDto(true, [], candidate)
            : new ImportPreviewDto(
                false,
                validation.FieldErrors.Count > 0
                    ? validation.FieldErrors
                    : [new FieldValidationError("config", "Configuration validation failed.")],
                null);

        await TryRecordAuditAsync(
            correlationId,
            caller.ActorSid,
            OperationIds.ValidateConfig,
            candidate?.InstanceId ?? "candidate",
            dto.Valid ? "valid" : "invalid",
            candidate?.Revision,
            dto.Valid ? null : validation.ErrorCode ?? ErrorCode.InvalidConfig,
            null,
            failClosedOnUnhealthy: false,
            cancellationToken);

        return JsonResponse(200, dto, correlationId);
    }

    private ManagementCommandResponse HandleListRoutes(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId)
    {
        if (!TryParsePaginationParams(request.Parameters, out int limit, out string? cursor, out string? paramError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, paramError);
        }

        TunnelRole role = _lifecycleController.GetStatus().Role;
        PagedResult<RouteSummaryDto>? page = _paginator.Paginate(
            OperationIds.ListRoutes,
            caller.ActorSid,
            string.Empty,
            limit,
            cursor,
            () => GetOrderedRouteSummaries(role),
            out string? cursorError);

        if (page is null)
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, cursorError);
        }

        return JsonResponse(200, new RoutePageDto(page.Items, page.NextCursor), correlationId);
    }

    private async Task<ManagementCommandResponse> HandleTestRouteAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        if (!TryGetRequiredRouteId(request.Parameters, out string routeId, out string? idError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, idError);
        }

        if (!TryCheckRouteExistsAndEnabled(routeId, out bool isEnabled))
        {
            return ProblemResponse(ErrorCode.NotFound, correlationId, $"Route '{routeId}' was not found.");
        }

        if (!isEnabled)
        {
            return ProblemResponse(
                ErrorCode.RouteDenied,
                correlationId,
                $"Route '{routeId}' is disabled and cannot be probed.");
        }

        RouteProbeGate gate = _probeGates.GetOrAdd(routeId, static _ => new RouteProbeGate());
        if (!gate.TryAcquire(_clock.UtcNow, ProbeCooldown))
        {
            return ProblemResponse(
                ErrorCode.RateLimited,
                correlationId,
                $"Probe for route '{routeId}' is throttled; retry after 10 seconds.");
        }

        try
        {
            DiagnosticResult result = await _diagnosticProbe.ProbeRouteAsync(routeId, correlationId, cancellationToken);
            if (result.Stages.Count != 7)
            {
                return ProblemResponse(
                    ErrorCode.InternalError,
                    correlationId,
                    $"Diagnostic probe returned {result.Stages.Count} stages instead of 7.");
            }

            var dto = new DiagnosticDto(
                result.CorrelationId,
                result.RouteId,
                result.ObservedAt,
                [.. result.Stages.Select(static s => new DiagnosticStageDto(s.Id, s.State, s.DurationMs, s.Code, s.Detail))]);

            await TryRecordAuditAsync(
                correlationId,
                caller.ActorSid,
                OperationIds.TestRoute,
                routeId,
                "completed",
                null,
                null,
                null,
                failClosedOnUnhealthy: false,
                cancellationToken);

            return JsonResponse(200, dto, correlationId);
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<ManagementCommandResponse> HandleDrainRouteAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        if (!TryGetRequiredRouteId(request.Parameters, out string routeId, out string? idError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, idError);
        }

        if (request.Parameters is null ||
            !request.Parameters.TryGetValue("seconds", out string? secondsRaw) ||
            !int.TryParse(secondsRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int seconds) ||
            seconds < 1 ||
            seconds > 3600)
        {
            return ProblemResponse(
                ErrorCode.InvalidRequest,
                correlationId,
                "Parameter 'seconds' is required and must be an integer between 1 and 3600.");
        }

        if (!TryCheckRouteExistsAndEnabled(routeId, out _))
        {
            return ProblemResponse(ErrorCode.NotFound, correlationId, $"Route '{routeId}' was not found.");
        }

        if (!_auditSink.IsHealthy)
        {
            return ProblemResponse(ErrorCode.AuditUnavailable, correlationId);
        }

        bool drained = await _sessionRegistry.BeginDrainAsync(routeId, TimeSpan.FromSeconds(seconds), cancellationToken);
        if (!drained)
        {
            return ProblemResponse(ErrorCode.NotFound, correlationId, $"Route '{routeId}' was not found.");
        }

        _routeRegistry.UpdateDrainState(routeId, true, _clock.UtcNow.AddSeconds(seconds));

        TunnelProblem? auditProblem = await TryRecordAuditAsync(
            correlationId,
            caller.ActorSid,
            OperationIds.DrainRoute,
            routeId,
            "completed",
            null,
            null,
            $"drainSeconds={seconds}",
            failClosedOnUnhealthy: true,
            cancellationToken);

        if (auditProblem is not null)
        {
            return ProblemResponse(auditProblem);
        }

        return JsonResponse(200, new ActionResultDto(correlationId, ActionOutcome.Completed), correlationId);
    }

    private ManagementCommandResponse HandleListSessions(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId)
    {
        if (!TryParsePaginationParams(request.Parameters, out int limit, out string? cursor, out string? paramError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, paramError);
        }

        PagedResult<SessionDto>? page = _paginator.Paginate(
            OperationIds.ListSessions,
            caller.ActorSid,
            string.Empty,
            limit,
            cursor,
            CollectOrderedSessions,
            out string? cursorError);

        if (page is null)
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, cursorError);
        }

        return JsonResponse(200, new SessionPageDto(page.Items, page.NextCursor), correlationId);
    }

    private async Task<ManagementCommandResponse> HandleTerminateSessionAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        if (request.Parameters is null ||
            !request.Parameters.TryGetValue("id", out string? rawSessionId) ||
            !Guid.TryParseExact(rawSessionId, "D", out Guid sessionId) && !Guid.TryParse(rawSessionId, out sessionId))
        {
            return ProblemResponse(
                ErrorCode.InvalidRequest,
                correlationId,
                "Parameter 'id' must be a valid UUID.");
        }

        if (!_auditSink.IsHealthy)
        {
            return ProblemResponse(ErrorCode.AuditUnavailable, correlationId);
        }

        bool terminated = await _sessionRegistry.TerminateSessionAsync(sessionId, caller.ActorSid, cancellationToken);
        if (!terminated)
        {
            await TryRecordAuditAsync(
                correlationId,
                caller.ActorSid,
                OperationIds.TerminateSession,
                sessionId.ToString("D"),
                "not_found",
                null,
                ErrorCode.NotFound,
                null,
                failClosedOnUnhealthy: false,
                cancellationToken);

            return ProblemResponse(ErrorCode.NotFound, correlationId, $"Session '{sessionId:D}' was not found.");
        }

        TunnelProblem? auditProblem = await TryRecordAuditAsync(
            correlationId,
            caller.ActorSid,
            OperationIds.TerminateSession,
            sessionId.ToString("D"),
            "completed",
            null,
            null,
            null,
            failClosedOnUnhealthy: true,
            cancellationToken);

        if (auditProblem is not null)
        {
            return ProblemResponse(auditProblem);
        }

        return JsonResponse(200, new ActionResultDto(correlationId, ActionOutcome.Completed), correlationId);
    }

    private async Task<ManagementCommandResponse> HandleListCertificatesAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        if (!TryParsePaginationParams(request.Parameters, out int limit, out string? cursor, out string? paramError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, paramError);
        }

        bool includeEligibleLocal = caller.Role == ManagementRole.Admin;
        IReadOnlyList<CertificateSummaryDto> allCerts = await CollectOrderedCertificatesAsync(
            includeEligibleLocal,
            caller.Role,
            cancellationToken);

        PagedResult<CertificateSummaryDto>? page = _paginator.Paginate(
            OperationIds.ListCertificates,
            caller.ActorSid,
            $"role={caller.Role}",
            limit,
            cursor,
            () => allCerts,
            out string? cursorError);

        if (page is null)
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, cursorError);
        }

        return JsonResponse(200, new CertificatePageDto(page.Items, page.NextCursor), correlationId);
    }

    private ManagementCommandResponse HandleListLogs(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId)
    {
        if (!TryParsePaginationParams(request.Parameters, out int limit, out string? cursor, out string? paramError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, paramError);
        }

        if (!TryParseLogFilters(request.Parameters, out LogQueryFilter? filter, out string? filterSignature, out string? filterError) ||
            filter is null)
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, filterError);
        }

        PagedResult<LogEventDto>? page = _paginator.Paginate(
            OperationIds.ListLogs,
            caller.ActorSid,
            filterSignature!,
            limit,
            cursor,
            () => CollectOrderedLogs(filter),
            out string? cursorError);

        if (page is null)
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, cursorError);
        }

        return JsonResponse(200, new LogPageDto(page.Items, page.NextCursor), correlationId);
    }

    private async Task<ManagementCommandResponse> HandlePreviewImportAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        if (!TryGetJsonObjectBytes(request.Body, out byte[]? jsonBytes, out string? bodyError))
        {
            return ProblemResponse(ErrorCode.InvalidRequest, correlationId, bodyError);
        }

        TunnelConfig? currentConfig = GetCurrentConfig();
        long currentRevision = Math.Max(1, GetCurrentRevision(currentConfig));
        TunnelRole expectedRole = _lifecycleController.GetStatus().Role;
        ConfigValidationContext validationContext = GetValidationContext();

        ImportPreviewDto dto;
        ErrorCode? auditErrorCode;
        string targetInstanceId;
        long? targetRevision;

        if (expectedRole == TunnelRole.Client)
        {
            ConfigValidationContext previewContext = validationContext with { RequireLocalTrustAccepted = false };
            ImportPreview preview = await _importExportService.PreviewImportAsync(
                jsonBytes!,
                currentConfig as ClientConfig,
                previewContext,
                cancellationToken: cancellationToken);

            ClientConfig? normalizedCandidate = preview.Valid && preview.Candidate is not null
                ? preview.Candidate with { Revision = currentRevision }
                : null;

            bool isValid = preview.Valid && normalizedCandidate is not null;
            IReadOnlyList<FieldValidationError> fieldErrors = isValid
                ? []
                : preview.FieldErrors.Count > 0
                    ? preview.FieldErrors
                    : [new FieldValidationError("config", "Import candidate failed validation.")];

            IReadOnlyList<ImportConflictDto> conflicts = preview.Conflicts
                .Select(static c => new ImportConflictDto(c.Field, c.Code, c.Message))
                .ToArray();

            dto = new ImportPreviewDto(
                isValid,
                fieldErrors,
                normalizedCandidate,
                preview.Warnings,
                conflicts,
                preview.AddedProfileIds,
                preview.UpdatedProfileIds,
                preview.AddedMappingIds,
                preview.UpdatedMappingIds);

            auditErrorCode = isValid ? null : ErrorCode.InvalidConfig;
            targetInstanceId = normalizedCandidate?.InstanceId ?? "candidate";
            targetRevision = normalizedCandidate?.Revision;
        }
        else
        {
            ConfigValidationResult validation = _configValidator.ValidateJson(
                jsonBytes!,
                expectedRole,
                out TunnelConfig? candidate,
                validationContext);

            TunnelConfig? normalizedCandidate = validation.IsValid && candidate is not null
                ? candidate with { Revision = currentRevision }
                : null;

            bool isValid = validation.IsValid && normalizedCandidate is not null;
            dto = new ImportPreviewDto(
                isValid,
                isValid
                    ? []
                    : validation.FieldErrors.Count > 0
                        ? validation.FieldErrors
                        : [new FieldValidationError("config", "Import candidate failed validation.")],
                normalizedCandidate);

            auditErrorCode = isValid ? null : validation.ErrorCode ?? ErrorCode.InvalidConfig;
            targetInstanceId = normalizedCandidate?.InstanceId ?? "candidate";
            targetRevision = normalizedCandidate?.Revision;
        }

        await TryRecordAuditAsync(
            correlationId,
            caller.ActorSid,
            OperationIds.PreviewImport,
            targetInstanceId,
            dto.Valid ? "valid" : "invalid",
            targetRevision,
            auditErrorCode,
            null,
            failClosedOnUnhealthy: false,
            cancellationToken);

        return JsonResponse(200, dto, correlationId);
    }

    private async Task<ManagementCommandResponse> HandleExportProfilesAsync(
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        TunnelConfig? config = GetCurrentConfig();
        if (config is null)
        {
            return ProblemResponse(ErrorCode.InternalError, correlationId, "Configuration is not loaded.");
        }

        TunnelConfig exportedConfig = config;
        if (config is ClientConfig clientConfig)
        {
            try
            {
                exportedConfig = _importExportService.SanitizeForExport(clientConfig, GetValidationContext());
            }
            catch (InvalidOperationException ex)
            {
                return ProblemResponse(ErrorCode.InvalidConfig, correlationId, ex.Message);
            }
        }

        await TryRecordAuditAsync(
            correlationId,
            caller.ActorSid,
            OperationIds.ExportProfiles,
            exportedConfig.InstanceId,
            "completed",
            GetCurrentRevision(exportedConfig),
            null,
            null,
            failClosedOnUnhealthy: false,
            cancellationToken);

        return JsonResponse(200, exportedConfig, correlationId);
    }

    private async Task<ManagementCommandResponse> HandleExportSupportAsync(
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        TunnelConfig? config = GetCurrentConfig();
        if (config is null)
        {
            return ProblemResponse(ErrorCode.InternalError, correlationId, "Configuration is not loaded.");
        }

        StatusSnapshot status = _lifecycleController.GetStatus();
        IReadOnlyList<RouteRuntimeStatus> routes = _routeRegistry
            .GetAllRoutes()
            .OrderBy(static r => r.Id, StringComparer.Ordinal)
            .ToArray();
        var summary = new ConfigSummarySnapshot(config.Role, GetCurrentRevision(config), GetEffectiveFeatures(), routes);

        byte[] archive = await _logEventStore.ExportSupportBundleAsync(status, summary, MaxExportBytes, cancellationToken);
        if (archive.Length == 0 || archive.Length > MaxExportBytes)
        {
            return ProblemResponse(
                ErrorCode.InternalError,
                correlationId,
                $"Support bundle size {archive.Length} bytes exceeds bounds.");
        }

        await TryRecordAuditAsync(
            correlationId,
            caller.ActorSid,
            OperationIds.ExportSupport,
            config.InstanceId,
            "completed",
            summary.Revision,
            null,
            $"bytes={archive.Length}",
            failClosedOnUnhealthy: false,
            cancellationToken);

        return new ManagementCommandResponse(
            200,
            null,
            null,
            correlationId,
            archive,
            "application/zip");
    }

    private async Task<ManagementCommandResponse> HandleExportAuditAsync(
        AuthIdentity caller,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        if (!_auditSink.IsHealthy)
        {
            return ProblemResponse(ErrorCode.AuditUnavailable, correlationId);
        }

        string instanceId = GetCurrentConfig()?.InstanceId ?? _lifecycleController.GetStatus().InstanceId;
        TunnelProblem? preAuditProblem = await TryRecordAuditAsync(
            correlationId,
            caller.ActorSid,
            OperationIds.ExportAudit,
            instanceId,
            "accepted",
            null,
            null,
            null,
            failClosedOnUnhealthy: true,
            cancellationToken);

        if (preAuditProblem is not null)
        {
            return ProblemResponse(preAuditProblem);
        }

        byte[] archive = await _auditSink.ExportArchiveAsync(MaxExportBytes, cancellationToken);
        if (archive.Length == 0 || archive.Length > MaxExportBytes)
        {
            return ProblemResponse(
                ErrorCode.InternalError,
                correlationId,
                $"Audit export size {archive.Length} bytes exceeds bounds.");
        }

        return new ManagementCommandResponse(
            200,
            null,
            null,
            correlationId,
            archive,
            "application/zip");
    }

    private TunnelConfig? GetCurrentConfig() => _configStore.Current ?? _policyStore.CurrentConfig;

    private long GetCurrentRevision(TunnelConfig? config) =>
        _configStore.CurrentRevision > 0
            ? _configStore.CurrentRevision
            : config?.Revision ?? 0;

    private FeaturesConfig GetEffectiveFeatures() =>
        _policyStore.GetSnapshot()?.EffectiveFeatures
        ?? GetCurrentConfig()?.Features
        ?? FeaturesConfig.DefaultP0;

    private ConfigValidationContext GetValidationContext() =>
        _validationContext ?? new ConfigValidationContext(GetEffectiveFeatures());

    private RouteSummaryDto[] GetOrderedRouteSummaries(TunnelRole role)
    {
        return _routeRegistry
            .GetAllRoutes()
            .OrderBy(static r => r.Id, StringComparer.Ordinal)
            .Select(r => new RouteSummaryDto(
                r.Id,
                r.Label,
                r.Environment,
                r.Enabled,
                r.ListenerState,
                r.Reachability,
                r.LastCheckedAt,
                r.ActiveSessions,
                role == TunnelRole.Gateway ? null : r.LocalEndpoint,
                r.LastErrorCode,
                r.Draining,
                r.DrainUntil,
                r.ReachabilitySource,
                r.ProfileId,
                r.RouteId,
                r.Protected,
                r.Quota,
                r.SqlExpectedServerName))
            .ToArray();
    }

    private IReadOnlyList<SessionDto> CollectOrderedSessions()
    {
        var collected = new List<SessionSnapshot>();
        string? innerCursor = null;
        int guard = 0;

        while (collected.Count < ManagementCursorPaginator.MaxSnapshotItems && guard++ < 256)
        {
            int batchSize = Math.Min(200, ManagementCursorPaginator.MaxSnapshotItems - collected.Count);
            PagedResult<SessionSnapshot> page = _sessionRegistry.ListSessions(batchSize, innerCursor);
            if (page.Items.Count == 0)
            {
                break;
            }

            foreach (SessionSnapshot item in page.Items)
            {
                collected.Add(item);
                if (collected.Count >= ManagementCursorPaginator.MaxSnapshotItems)
                {
                    break;
                }
            }

            if (string.IsNullOrEmpty(page.NextCursor))
            {
                break;
            }

            innerCursor = page.NextCursor;
        }

        return collected
            .OrderBy(static s => s.StartedAt)
            .ThenBy(static s => s.Id)
            .Select(static s => new SessionDto(
                s.Id,
                s.CorrelationId,
                s.RouteId,
                s.IdentityId,
                s.State,
                s.StartedAt,
                s.BytesUp,
                s.BytesDown))
            .ToArray();
    }

    private async Task<IReadOnlyList<CertificateSummaryDto>> CollectOrderedCertificatesAsync(
        bool includeEligibleLocal,
        ManagementRole role,
        CancellationToken cancellationToken)
    {
        var collected = new List<CertificateMetadata>();
        string? innerCursor = null;
        int guard = 0;

        while (collected.Count < ManagementCursorPaginator.MaxSnapshotItems && guard++ < 256)
        {
            int batchSize = Math.Min(200, ManagementCursorPaginator.MaxSnapshotItems - collected.Count);
            PagedResult<CertificateMetadata> page = await _certificateInventory.ListCertificatesAsync(
                includeEligibleLocal,
                batchSize,
                innerCursor,
                cancellationToken);

            if (page.Items.Count == 0)
            {
                break;
            }

            foreach (CertificateMetadata cert in page.Items)
            {
                if (role == ManagementRole.Operator && cert.Configured == false)
                {
                    continue;
                }

                collected.Add(cert);
                if (collected.Count >= ManagementCursorPaginator.MaxSnapshotItems)
                {
                    break;
                }
            }

            if (string.IsNullOrEmpty(page.NextCursor))
            {
                break;
            }

            innerCursor = page.NextCursor;
        }

        return collected
            .OrderBy(static c => c.FingerprintSha256, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static c => c.Store)
            .Select(static c => new CertificateSummaryDto(
                c.FingerprintSha256,
                c.Store,
                c.Subject,
                c.NotBefore,
                c.NotAfter,
                c.HasAccessibleKey,
                c.Eligible,
                c.Eku,
                c.San,
                c.Configured))
            .ToArray();
    }

    private LogEventDto[] CollectOrderedLogs(LogQueryFilter filter)
    {
        var collected = new List<LogEventRecord>();
        string? innerCursor = null;
        int guard = 0;

        while (collected.Count < ManagementCursorPaginator.MaxSnapshotItems && guard++ < 256)
        {
            int batchSize = Math.Min(200, ManagementCursorPaginator.MaxSnapshotItems - collected.Count);
            PagedResult<LogEventRecord> page = _logEventStore.Query(filter, batchSize, innerCursor);
            if (page.Items.Count == 0)
            {
                break;
            }

            foreach (LogEventRecord item in page.Items)
            {
                collected.Add(item);
                if (collected.Count >= ManagementCursorPaginator.MaxSnapshotItems)
                {
                    break;
                }
            }

            if (string.IsNullOrEmpty(page.NextCursor))
            {
                break;
            }

            innerCursor = page.NextCursor;
        }

        return collected
            .OrderByDescending(static l => l.Timestamp)
            .ThenByDescending(static l => l.SequenceNumber)
            .Select(static l => new LogEventDto(
                l.Timestamp,
                l.EventId,
                l.Level,
                l.Message,
                l.RouteId,
                l.CorrelationId,
                l.ErrorCode))
            .ToArray();
    }

    private bool TryCheckRouteExistsAndEnabled(string routeId, out bool isEnabled)
    {
        TunnelConfig? config = GetCurrentConfig();
        if (config is GatewayConfig gw)
        {
            RouteConfig? route = gw.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.Ordinal));
            if (route is not null)
            {
                isEnabled = route.Enabled;
                return true;
            }
        }
        else if (config is ClientConfig client)
        {
            MappingConfig? mapping = client.Mappings.FirstOrDefault(m => string.Equals(m.Id, routeId, StringComparison.Ordinal));
            if (mapping is not null)
            {
                isEnabled = mapping.Enabled;
                return true;
            }
        }

        RouteRuntimeStatus? runtimeRoute = _routeRegistry.GetRoute(routeId);
        if (runtimeRoute is not null)
        {
            isEnabled = runtimeRoute.Enabled;
            return true;
        }

        isEnabled = false;
        return false;
    }

    private bool TryParseLogFilters(
        IReadOnlyDictionary<string, string>? parameters,
        out LogQueryFilter? filter,
        out string? filterSignature,
        out string? errorDetail)
    {
        filter = null;
        filterSignature = null;
        errorDetail = null;

        LogSeverity? level = null;
        string? routeId = null;
        DateTimeOffset? from = null;
        DateTimeOffset? to = null;

        if (parameters is not null)
        {
            if (parameters.TryGetValue("level", out string? levelRaw) && !string.IsNullOrWhiteSpace(levelRaw))
            {
                if (!TryParseLogSeverity(levelRaw, out LogSeverity parsedLevel))
                {
                    errorDetail = $"Invalid log level '{levelRaw}'.";
                    return false;
                }

                level = parsedLevel;
            }

            if (parameters.TryGetValue("routeId", out string? routeRaw) && !string.IsNullOrWhiteSpace(routeRaw))
            {
                if (!IdentifierRegex().IsMatch(routeRaw))
                {
                    errorDetail = "Invalid 'routeId' filter format.";
                    return false;
                }

                routeId = routeRaw;
            }

            if (parameters.TryGetValue("from", out string? fromRaw) && !string.IsNullOrWhiteSpace(fromRaw))
            {
                if (!DateTimeOffset.TryParse(fromRaw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedFrom))
                {
                    errorDetail = "Invalid 'from' timestamp format; expected RFC 3339.";
                    return false;
                }

                from = parsedFrom.ToUniversalTime();
            }

            if (parameters.TryGetValue("to", out string? toRaw) && !string.IsNullOrWhiteSpace(toRaw))
            {
                if (!DateTimeOffset.TryParse(toRaw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedTo))
                {
                    errorDetail = "Invalid 'to' timestamp format; expected RFC 3339.";
                    return false;
                }

                to = parsedTo.ToUniversalTime();
            }
        }

        if (from.HasValue && to.HasValue)
        {
            if (from.Value > to.Value)
            {
                errorDetail = "'from' timestamp must be earlier than or equal to 'to' timestamp.";
                return false;
            }

            int configuredRetention = GetCurrentConfig()?.Logging.DiagnosticRetentionDays ?? 14;
            int maxWindowDays = Math.Clamp(configuredRetention, 1, 14);
            if ((to.Value - from.Value) > TimeSpan.FromDays(maxWindowDays))
            {
                errorDetail = $"Log query window cannot exceed {maxWindowDays} days.";
                return false;
            }
        }

        filter = new LogQueryFilter(level, routeId, from, to);
        filterSignature = string.Create(
            CultureInfo.InvariantCulture,
            $"level={level?.ToString() ?? ""};routeId={routeId ?? ""};from={from?.UtcTicks.ToString(CultureInfo.InvariantCulture) ?? ""};to={to?.UtcTicks.ToString(CultureInfo.InvariantCulture) ?? ""}");
        return true;
    }

    private async Task<TunnelProblem?> TryRecordAuditAsync(
        Guid correlationId,
        string actorSid,
        string action,
        string target,
        string outcome,
        long? revision,
        ErrorCode? errorCode,
        string? detail,
        bool failClosedOnUnhealthy,
        CancellationToken cancellationToken)
    {
        if (failClosedOnUnhealthy && !_auditSink.IsHealthy)
        {
            return ErrorCatalog.ToProblem(ErrorCode.AuditUnavailable, correlationId);
        }

        var auditEvent = new AuditEvent(
            Guid.NewGuid(),
            correlationId,
            _clock.UtcNow,
            actorSid,
            action,
            target,
            outcome,
            revision,
            errorCode,
            detail);

        try
        {
            await _auditSink.WriteAsync(auditEvent, cancellationToken);
            return null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Audit sink write failed for {Action} ({CorrelationId}).", action, correlationId);
            return failClosedOnUnhealthy
                ? ErrorCatalog.ToProblem(ErrorCode.AuditUnavailable, correlationId)
                : null;
        }
    }

    private static bool TouchesProtectedRoute(TunnelConfig current, TunnelConfig candidate) =>
        AtomicFileConfigStore.RequiresProductionConfirmation(current, candidate);

    private static bool TryParsePaginationParams(
        IReadOnlyDictionary<string, string>? parameters,
        out int limit,
        out string? cursor,
        out string? errorDetail)
    {
        limit = ManagementCursorPaginator.DefaultLimit;
        cursor = null;
        errorDetail = null;

        if (parameters is null)
        {
            return true;
        }

        if (parameters.TryGetValue("limit", out string? limitRaw) && !string.IsNullOrWhiteSpace(limitRaw))
        {
            if (!int.TryParse(limitRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out limit) ||
                limit < 1 ||
                limit > ManagementCursorPaginator.MaxLimit)
            {
                errorDetail = $"Query parameter 'limit' must be an integer between 1 and {ManagementCursorPaginator.MaxLimit}.";
                return false;
            }
        }

        if (parameters.TryGetValue("cursor", out string? cursorRaw))
        {
            if (string.IsNullOrWhiteSpace(cursorRaw) || cursorRaw.Length > ManagementCursorPaginator.MaxCursorLength)
            {
                errorDetail = "Query parameter 'cursor' is invalid.";
                return false;
            }

            cursor = cursorRaw;
        }

        return true;
    }

    private static bool TryGetRequiredRouteId(
        IReadOnlyDictionary<string, string>? parameters,
        out string routeId,
        out string? errorDetail)
    {
        routeId = string.Empty;
        errorDetail = null;

        if (parameters is null ||
            !parameters.TryGetValue("id", out string? rawId) ||
            string.IsNullOrWhiteSpace(rawId) ||
            !IdentifierRegex().IsMatch(rawId))
        {
            errorDetail = "Route identifier 'id' is missing or invalid.";
            return false;
        }

        routeId = rawId;
        return true;
    }

    private static bool TryParseQuotedRevision(string raw, out long revision)
    {
        revision = 0;
        if (!QuotedRevisionRegex().IsMatch(raw))
        {
            return false;
        }

        string numeric = raw[1..^1];
        return long.TryParse(numeric, NumberStyles.None, CultureInfo.InvariantCulture, out revision) && revision >= 1;
    }

    private static bool TryGetJsonObjectBytes(
        JsonElement? body,
        out byte[]? jsonBytes,
        out string? errorDetail)
    {
        jsonBytes = null;
        errorDetail = null;

        if (body is null || body.Value.ValueKind == JsonValueKind.Undefined || body.Value.ValueKind == JsonValueKind.Null)
        {
            errorDetail = "Request body is required.";
            return false;
        }

        if (body.Value.ValueKind != JsonValueKind.Object)
        {
            errorDetail = "Request body must be a JSON object.";
            return false;
        }

        jsonBytes = Encoding.UTF8.GetBytes(body.Value.GetRawText());
        return true;
    }

    private static bool TryParseLogSeverity(string value, out LogSeverity severity)
    {
        switch (value.Trim().ToLowerInvariant())
        {
            case "debug":
                severity = LogSeverity.Debug;
                return true;
            case "info":
                severity = LogSeverity.Info;
                return true;
            case "warning":
                severity = LogSeverity.Warning;
                return true;
            case "error":
                severity = LogSeverity.Error;
                return true;
            case "critical":
                severity = LogSeverity.Critical;
                return true;
            default:
                severity = default;
                return false;
        }
    }

    private static StatusDto MapStatus(StatusSnapshot s) =>
        new(
            s.Role,
            s.Version,
            s.InstanceId,
            s.Revision,
            s.ServiceState,
            s.Readiness,
            s.ManagementHealthy,
            s.AuditHealthy,
            s.LoggingHealthy,
            s.StartedAt,
            s.ObservedAt,
            s.ActiveSessions,
            s.PendingSessions,
            s.BytesUp,
            s.BytesDown,
            s.Features,
            s.CanMutate);

    private static string FormatEtag(long revision) => $"\"{revision.ToString(CultureInfo.InvariantCulture)}\"";

    private static ManagementCommandResponse JsonResponse(int status, object body, Guid correlationId, string? etag = null) =>
        new(status, body, etag, correlationId, null, "application/json; charset=utf-8");

    private static ManagementCommandResponse ProblemResponse(
        ErrorCode code,
        Guid correlationId,
        string? detail = null,
        IReadOnlyList<FieldValidationError>? fieldErrors = null) =>
        ProblemResponse(ErrorCatalog.ToProblem(code, correlationId, detail, fieldErrors));

    private static ManagementCommandResponse ProblemResponse(TunnelProblem problem) =>
        new(problem.Status, problem, null, problem.CorrelationId, null, "application/problem+json");

    [GeneratedRegex("^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex IdentifierRegex();

    [GeneratedRegex("^\"[0-9]+\"$", RegexOptions.CultureInvariant)]
    private static partial Regex QuotedRevisionRegex();

    public void Dispose() => _configWriteLock.Dispose();

    private sealed class RouteProbeGate
    {
        private readonly Lock _lock = new();
        private bool _inFlight;
        private DateTimeOffset? _lastStartedUtc;

        public bool TryAcquire(DateTimeOffset nowUtc, TimeSpan cooldown)
        {
            lock (_lock)
            {
                if (_inFlight)
                {
                    return false;
                }

                if (_lastStartedUtc.HasValue && (nowUtc - _lastStartedUtc.Value) < cooldown)
                {
                    return false;
                }

                _inFlight = true;
                _lastStartedUtc = nowUtc;
                return true;
            }
        }

        public void Release()
        {
            lock (_lock)
            {
                _inFlight = false;
            }
        }
    }
}
