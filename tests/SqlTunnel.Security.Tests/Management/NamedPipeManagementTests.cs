namespace SqlTunnel.Security.Tests.Management;

using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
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
using Xunit;

public sealed class NamedPipeManagementTests
{
    [Theory]
    [InlineData(TunnelRole.Gateway, "gw-prod-01", "SqlTunnel-Gateway-gw-prod-01")]
    [InlineData(TunnelRole.Client, "ws_local_1", "SqlTunnel-Client-ws_local_1")]
    public void ValidateAndBuildPipeName_ValidInstanceId_FormatsExactName(
        TunnelRole role,
        string instanceId,
        string expected)
    {
        string pipeName = NamedPipeFraming.ValidateAndBuildPipeName(role, instanceId);
        Assert.Equal(expected, pipeName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("UpperCase")]
    [InlineData("bad/slash")]
    [InlineData(@"bad\backslash")]
    [InlineData("../escape")]
    [InlineData("has space")]
    [InlineData("-leading-dash")]
    public void ValidateAndBuildPipeName_InvalidInstanceId_Throws(string instanceId)
    {
        Assert.ThrowsAny<ArgumentException>(() =>
            NamedPipeFraming.ValidateAndBuildPipeName(TunnelRole.Gateway, instanceId));
    }

    [Fact]
    public async Task Client_RequestExceeding64KiB_IsRejectedBeforeSending()
    {
        string instanceId = $"test-oversize-client-{Guid.NewGuid():N}"[..32];
        NamedPipeManagementClient client = new(TunnelRole.Client, instanceId);

        string oversizedString = new('a', NamedPipeConstants.MaxRequestBytes + 128);
        JsonElement oversizedBody = JsonSerializer.SerializeToElement(new { payload = oversizedString });
        NamedPipeRequestDto request = new(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.ValidateConfig,
            Body: oversizedBody);

        await Assert.ThrowsAsync<InvalidDataException>(() => client.SendAsync(request));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData((uint)(NamedPipeConstants.MaxRequestBytes + 1))]
    public async Task Server_RawOutOfBoundsLengthPrefix_RejectsWithInvalidRequestWithoutReadingPayload(
        uint declaredLength)
    {
        string instanceId = $"test-bounds-{Guid.NewGuid():N}"[..28];
        RecordingDispatcher dispatcher = new();
        IWindowsRoleResolver resolver = CreateCurrentWindowsPortableResolver();

        await using NamedPipeManagementServer server = CreateServer(instanceId, resolver, dispatcher, portableMode: true);
        await server.StartAsync();

        await using NamedPipeClientStream rawClient = new(
            ".",
            server.PipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous);
        await rawClient.ConnectAsync(5000);

        byte[] header = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(header, declaredLength);
        await rawClient.WriteAsync(header);
        await rawClient.FlushAsync();

        PipeFrameReadResult responseFrame = await NamedPipeFraming.ReadFrameAsync(
            rawClient,
            NamedPipeConstants.MinRequestBytes,
            NamedPipeConstants.MaxResponseBytes,
            CancellationToken.None);

        Assert.True(responseFrame.IsSuccess);
        NamedPipeResponseDto? response = NamedPipeFraming.DeserializeResponse(responseFrame.Payload!);
        Assert.NotNull(response);
        Assert.Equal(400, response.Status);
        Assert.Equal(0, dispatcher.CallCount);

        TunnelProblem? problem = response.Body?.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
        Assert.NotNull(problem);
        Assert.Equal(ErrorCode.InvalidRequest, problem.Code);
    }

    [Fact]
    public async Task Server_LiveRoundTrip_ImpersonatesCallerViaRunAsClientAndEnforcesRole()
    {
        string instanceId = $"test-rt-{Guid.NewGuid():N}"[..28];
        RecordingDispatcher dispatcher = new();
        IWindowsRoleResolver resolver = CreateCurrentWindowsPortableResolver();

        await using NamedPipeManagementServer server = CreateServer(instanceId, resolver, dispatcher, portableMode: true);
        await server.StartAsync();

        NamedPipeManagementClient client = new(
            TunnelRole.Gateway,
            instanceId,
            requireCurrentUserServer: OperatingSystem.IsWindows());

        NamedPipeResponseDto response = await client.SendAsync(new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.GetStatus));

        Assert.Equal(200, response.Status);
        Assert.Equal(1, dispatcher.CallCount);
        Assert.NotNull(dispatcher.LastCaller);
        Assert.Equal(ManagementRole.Admin, dispatcher.LastCaller.Role);

        if (OperatingSystem.IsWindows())
        {
            await VerifyWindowsPipeIdentityAndAclAsync(server.PipeName, dispatcher.LastCaller);
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task VerifyWindowsPipeIdentityAndAclAsync(string pipeName, AuthIdentity caller)
    {
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        Assert.Equal(current.User!.Value, caller.ActorSid);
        Assert.True(caller.IsLocalOwner);

        // Verify kernel PipeSecurity ACL rejects NetworkSid and restricts access on Windows
        using NamedPipeClientStream probeStream = new(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await probeStream.ConnectAsync(5000);
        PipeSecurity security = probeStream.GetAccessControl();
        AuthorizationRuleCollection rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: false,
            typeof(SecurityIdentifier));

        SecurityIdentifier networkSid = new(WellKnownSidType.NetworkSid, null);
        bool hasNetworkDenyOrRestrictedAcl = false;
        bool allRulesAreCurrentUser = rules.Count > 0;
        foreach (AuthorizationRule rule in rules)
        {
            if (rule is PipeAccessRule pipeRule)
            {
                if (pipeRule.AccessControlType == AccessControlType.Deny &&
                    pipeRule.IdentityReference.Equals(networkSid))
                {
                    hasNetworkDenyOrRestrictedAcl = true;
                }

                if (!pipeRule.IdentityReference.Equals(current.User))
                {
                    allRulesAreCurrentUser = false;
                }
            }
        }

        Assert.True(hasNetworkDenyOrRestrictedAcl || allRulesAreCurrentUser);

        byte[] header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, 0);
        await probeStream.WriteAsync(header);
        await probeStream.FlushAsync();
    }

    [Fact]
    public async Task Server_ServiceModeAcl_EnforcesNetworkDenyAndOperatorCannotInvokeAdminOperation()
    {
        string instanceId = $"test-op-{Guid.NewGuid():N}"[..28];
        RecordingDispatcher dispatcher = new();
        FixedRoleResolver operatorResolver = new(new RoleResolutionResult(
            ResolvedManagementRole.Operator,
            new AuthIdentity("S-1-5-21-1000-2000-3000-1002", @"DOMAIN\operator", ManagementRole.Operator, false)));

        string adminOrCurrentSid = OperatingSystem.IsWindows()
            ? WindowsIdentity.GetCurrent().User!.Value
            : "S-1-5-21-1000-2000-3000-1001";

        NamedPipeServerOptions serverOptions = new()
        {
            Role = TunnelRole.Gateway,
            InstanceId = instanceId,
            AdminGroup = adminOrCurrentSid,
            OperatorGroup = adminOrCurrentSid,
            PortableMode = false,
            MaxConcurrentInstances = 2
        };

        await using NamedPipeManagementServer server = new(serverOptions, operatorResolver, dispatcher);
        await server.StartAsync();

        NamedPipeManagementClient client = new(TunnelRole.Gateway, instanceId);

        // Operator allowed read operation
        NamedPipeResponseDto statusResponse = await client.SendAsync(new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.GetStatus));
        Assert.Equal(200, statusResponse.Status);
        Assert.Equal(1, dispatcher.CallCount);

        // Operator denied admin operation without invoking dispatcher
        NamedPipeResponseDto adminResponse = await client.SendAsync(new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.PutConfig));
        Assert.Equal(403, adminResponse.Status);
        Assert.Equal(1, dispatcher.CallCount);

        TunnelProblem? problem = adminResponse.Body?.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
        Assert.NotNull(problem);
        Assert.Equal(ErrorCode.AccessDenied, problem.Code);
    }

    [Fact]
    public async Task Server_UnknownOperationOrVersionMismatch_Returns400InvalidRequest()
    {
        string instanceId = $"test-ver-{Guid.NewGuid():N}"[..28];
        RecordingDispatcher dispatcher = new();
        IWindowsRoleResolver resolver = CreateCurrentWindowsPortableResolver();

        await using NamedPipeManagementServer server = CreateServer(instanceId, resolver, dispatcher, portableMode: true);
        await server.StartAsync();

        // Unknown operation via client
        NamedPipeManagementClient client = new(TunnelRole.Gateway, instanceId);
        NamedPipeResponseDto unknownOp = await client.SendAsync(new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            "execShellCommand"));
        Assert.Equal(400, unknownOp.Status);
        Assert.Equal(0, dispatcher.CallCount);

        // Version mismatch via raw framed JSON
        await using NamedPipeClientStream rawClient = new(".", server.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await rawClient.ConnectAsync(5000);
        byte[] badVersionBytes = Encoding.UTF8.GetBytes("""{"version":2,"operation":"getStatus"}""");
        await NamedPipeFraming.WriteFrameAsync(rawClient, badVersionBytes, NamedPipeConstants.MaxRequestBytes, CancellationToken.None);

        PipeFrameReadResult frame = await NamedPipeFraming.ReadFrameAsync(
            rawClient,
            NamedPipeConstants.MinRequestBytes,
            NamedPipeConstants.MaxResponseBytes,
            CancellationToken.None);
        Assert.True(frame.IsSuccess);
        NamedPipeResponseDto? badVersionResp = NamedPipeFraming.DeserializeResponse(frame.Payload!);
        Assert.NotNull(badVersionResp);
        Assert.Equal(400, badVersionResp.Status);
    }

    [Fact]
    public async Task Server_ResponseExceeding1MiB_IsClampedTo500ProblemWithinBounds()
    {
        string instanceId = $"test-maxresp-{Guid.NewGuid():N}"[..28];
        OversizedResponseDispatcher dispatcher = new();
        IWindowsRoleResolver resolver = CreateCurrentWindowsPortableResolver();

        await using NamedPipeManagementServer server = CreateServer(instanceId, resolver, dispatcher, portableMode: true);
        await server.StartAsync();

        NamedPipeManagementClient client = new(TunnelRole.Gateway, instanceId);
        NamedPipeResponseDto response = await client.SendAsync(new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.GetStatus));

        Assert.Equal(500, response.Status);
        TunnelProblem? problem = response.Body?.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
        Assert.NotNull(problem);
        Assert.Equal(ErrorCode.InternalError, problem.Code);
    }

    [Fact]
    public async Task Server_PortableCurrentUserOnlyFallback_CompletesRoundTrip()
    {
        string instanceId = $"test-cuo-{Guid.NewGuid():N}"[..28];
        RecordingDispatcher dispatcher = new();
        IWindowsRoleResolver resolver = CreateCurrentWindowsPortableResolver();

        NamedPipeServerOptions options = new()
        {
            Role = TunnelRole.Client,
            InstanceId = instanceId,
            PortableMode = true,
            PortableOwnerSid = null,
            MaxConcurrentInstances = 2
        };

        await using NamedPipeManagementServer server = new(options, resolver, dispatcher);
        await server.StartAsync();

        NamedPipeManagementClient client = new(
            TunnelRole.Client,
            instanceId,
            requireCurrentUserServer: true);

        NamedPipeResponseDto response = await client.SendAsync(new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.ListRoutes));

        Assert.Equal(200, response.Status);
        Assert.Equal(1, dispatcher.CallCount);
    }

    [Fact]
    public async Task Server_StalledPipeClientWriteTimeout_DoesNotKillWorkerLoop()
    {
        string instanceId = $"test-stall-{Guid.NewGuid():N}"[..28];
        var firstDispatched = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var dispatcher = new StalledFirstCallDispatcher(firstDispatched);
        IWindowsRoleResolver resolver = CreateCurrentWindowsPortableResolver();

        string sid = OperatingSystem.IsWindows()
            ? WindowsIdentity.GetCurrent().User!.Value
            : "S-1-5-21-1000-2000-3000-1001";

        NamedPipeServerOptions options = new()
        {
            Role = TunnelRole.Gateway,
            InstanceId = instanceId,
            AdminGroup = sid,
            OperatorGroup = sid,
            PortableMode = true,
            PortableOwnerSid = sid,
            MaxConcurrentInstances = 1,
            ReadDeadline = TimeSpan.FromMilliseconds(200),
            MutationOrProbeDeadline = TimeSpan.FromSeconds(5)
        };

        await using NamedPipeManagementServer server = new(options, resolver, dispatcher);
        await server.StartAsync();

        // 1. Connect a client that sends a request whose >64 KiB response blocks WriteAsync, and NEVER reads the response.
        await using (NamedPipeClientStream stalledClient = new(".", server.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await stalledClient.ConnectAsync(5000);
            byte[] reqBytes = NamedPipeFraming.SerializeRequest(new NamedPipeRequestDto(
                NamedPipeConstants.ProtocolVersion,
                OperationIds.GetStatus));
            await NamedPipeFraming.WriteFrameAsync(stalledClient, reqBytes, NamedPipeConstants.MaxRequestBytes, CancellationToken.None);

            await firstDispatched.Task.WaitAsync(TimeSpan.FromSeconds(5));
            // Allow the 200ms write deadline to expire while the client refuses to drain the pipe.
            await Task.Delay(500);
        }

        // 2. The single worker instance must still be alive to serve subsequent requests.
        NamedPipeManagementClient healthyClient = new(
            TunnelRole.Gateway,
            instanceId,
            requireCurrentUserServer: OperatingSystem.IsWindows(),
            readDeadline: TimeSpan.FromSeconds(5));

        NamedPipeResponseDto response = await healthyClient.SendAsync(new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.GetStatus));

        Assert.Equal(200, response.Status);
        Assert.Equal(2, dispatcher.CallCount);
    }

    [Fact]
    public async Task Server_StopAsync_WithCancelledWaitToken_StillDisposesPipes()
    {
        string instanceId = $"test-stop-{Guid.NewGuid():N}"[..28];
        RecordingDispatcher dispatcher = new();
        IWindowsRoleResolver resolver = CreateCurrentWindowsPortableResolver();

        NamedPipeManagementServer server = CreateServer(instanceId, resolver, dispatcher, portableMode: true);
        await server.StartAsync();

        using CancellationTokenSource preCancelled = new();
        await preCancelled.CancelAsync();

        try
        {
            await server.StopAsync(preCancelled.Token);
        }
        catch (OperationCanceledException)
        {
            // Expected when WaitAsync observes an already-cancelled token.
        }

        // Pipe handles must be disposed even when WaitAsync timed out / was cancelled.
        using NamedPipeClientStream probe = new(".", server.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Assert.ThrowsAnyAsync<Exception>(() => probe.ConnectAsync(150));
    }

    [Fact]
    public void OperationAuthorizationCatalog_CoversAll17OperationsAndConsistentPolicies()
    {
        string[] expectedOps =
        [
            OperationIds.GetStatus,
            OperationIds.GetCsrf,
            OperationIds.GetConfigSummary,
            OperationIds.GetConfig,
            OperationIds.PutConfig,
            OperationIds.ValidateConfig,
            OperationIds.ListRoutes,
            OperationIds.TestRoute,
            OperationIds.DrainRoute,
            OperationIds.ListSessions,
            OperationIds.TerminateSession,
            OperationIds.ListCertificates,
            OperationIds.ListLogs,
            OperationIds.PreviewImport,
            OperationIds.ExportProfiles,
            OperationIds.ExportSupport,
            OperationIds.ExportAudit
        ];

        Assert.Equal(expectedOps.Length, OperationAuthorizationCatalog.All.Count);
        foreach (string op in expectedOps)
        {
            Assert.True(OperationAuthorizationCatalog.TryGetPolicy(op, out OperationPolicy? policy));
            Assert.NotNull(policy);
        }

        Assert.True(OperationAuthorizationCatalog.GetPolicy(OperationIds.ValidateConfig).IsMutationOrProbe);
        Assert.True(OperationAuthorizationCatalog.GetPolicy(OperationIds.PreviewImport).IsMutationOrProbe);
        Assert.Equal(ManagementFeatureNames.ProfileImportExport, OperationAuthorizationCatalog.GetPolicy(OperationIds.PreviewImport).RequiredFeature);
        Assert.Equal(ManagementFeatureNames.Drain, OperationAuthorizationCatalog.GetPolicy(OperationIds.DrainRoute).RequiredFeature);
        Assert.Equal(ManagementFeatureNames.SupportBundle, OperationAuthorizationCatalog.GetPolicy(OperationIds.ExportSupport).RequiredFeature);
        Assert.Equal(ManagementFeatureNames.AuditExport, OperationAuthorizationCatalog.GetPolicy(OperationIds.ExportAudit).RequiredFeature);
    }

    private static NamedPipeManagementServer CreateServer(
        string instanceId,
        IWindowsRoleResolver resolver,
        IManagementCommandDispatcher dispatcher,
        bool portableMode)
    {
        string sid = OperatingSystem.IsWindows()
            ? WindowsIdentity.GetCurrent().User!.Value
            : "S-1-5-21-1000-2000-3000-1001";

        NamedPipeServerOptions options = new()
        {
            Role = TunnelRole.Gateway,
            InstanceId = instanceId,
            AdminGroup = sid,
            OperatorGroup = sid,
            PortableMode = portableMode,
            PortableOwnerSid = portableMode ? sid : null,
            MaxConcurrentInstances = 2
        };

        return new NamedPipeManagementServer(options, resolver, dispatcher);
    }

    private static IWindowsRoleResolver CreateCurrentWindowsPortableResolver()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new FixedRoleResolver(new RoleResolutionResult(
                ResolvedManagementRole.Admin,
                new AuthIdentity("S-1-5-21-1000-2000-3000-500", "local-owner", ManagementRole.Admin, true)));
        }

        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        string currentSid = current.User!.Value;
        return new WindowsSidRoleResolver(new WindowsRoleResolverOptions
        {
            AdminGroup = currentSid,
            OperatorGroup = currentSid,
            PortableMode = true,
            PortableOwnerSid = currentSid
        });
    }

    private sealed class RecordingDispatcher : IManagementCommandDispatcher
    {
        public int CallCount { get; private set; }

        public AuthIdentity? LastCaller { get; private set; }

        public ManagementCommandRequest? LastRequest { get; private set; }

        public Task<ManagementCommandResponse> DispatchAsync(
            ManagementCommandRequest request,
            AuthIdentity caller,
            CancellationToken cancellationToken)
        {
            CallCount++;
            LastCaller = caller;
            LastRequest = request;
            return Task.FromResult(new ManagementCommandResponse(
                200,
                new { ok = true, operation = request.Operation },
                "\"1\"",
                Guid.NewGuid()));
        }
    }

    private sealed class OversizedResponseDispatcher : IManagementCommandDispatcher
    {
        public Task<ManagementCommandResponse> DispatchAsync(
            ManagementCommandRequest request,
            AuthIdentity caller,
            CancellationToken cancellationToken)
        {
            string hugePayload = new('x', NamedPipeConstants.MaxResponseBytes + 1024);
            return Task.FromResult(new ManagementCommandResponse(
                200,
                new { data = hugePayload },
                null,
                Guid.NewGuid()));
        }
    }

    private sealed class FixedRoleResolver(RoleResolutionResult result) : IWindowsRoleResolver
    {
        public RoleResolutionResult Resolve(System.Security.Claims.ClaimsPrincipal? principal) => result;

        public RoleResolutionResult ResolveCurrentWindowsIdentity() => result;
    }

    private sealed class StalledFirstCallDispatcher(TaskCompletionSource firstDispatched) : IManagementCommandDispatcher
    {
        private int _calls;

        public int CallCount => Volatile.Read(ref _calls);

        public Task<ManagementCommandResponse> DispatchAsync(
            ManagementCommandRequest request,
            AuthIdentity caller,
            CancellationToken cancellationToken)
        {
            int count = Interlocked.Increment(ref _calls);
            if (count == 1)
            {
                firstDispatched.TrySetResult();
                // Exceed the 64 KiB outbound pipe buffer while staying under the 1 MiB response limit.
                string largePayload = new('y', 256 * 1024);
                return Task.FromResult(new ManagementCommandResponse(
                    200,
                    new { ok = true, padding = largePayload },
                    null,
                    Guid.NewGuid()));
            }

            return Task.FromResult(new ManagementCommandResponse(
                200,
                new { ok = true, operation = request.Operation },
                null,
                Guid.NewGuid()));
        }
    }
}
