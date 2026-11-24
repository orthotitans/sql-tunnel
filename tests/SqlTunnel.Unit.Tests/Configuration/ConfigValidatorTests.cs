namespace SqlTunnel.Unit.Tests.Configuration;

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using Xunit;

public sealed class ConfigValidatorTests
{
    private readonly ConfigValidator _validator = new();

    [Fact]
    public void GatewayExampleJson_PassesValidation()
    {
        byte[] json = File.ReadAllBytes(Path.Combine(FindRepoRoot(), "config", "gateway.example.json"));

        ConfigValidationResult result = _validator.ValidateJson(json, TunnelRole.Gateway, out TunnelConfig? parsed);

        Assert.True(result.IsValid);
        Assert.Empty(result.FieldErrors);
        Assert.Null(result.ErrorCode);
        GatewayConfig gateway = Assert.IsType<GatewayConfig>(parsed);
        Assert.Equal("10.20.0.10", gateway.Listener.BindAddress);

        ConfigValidationResult modelResult = _validator.Validate(gateway, TunnelRole.Gateway);
        Assert.True(modelResult.IsValid);
    }

    [Fact]
    public void ClientExampleJson_PassesValidation()
    {
        byte[] json = File.ReadAllBytes(Path.Combine(FindRepoRoot(), "config", "client.example.json"));

        ConfigValidationResult result = _validator.ValidateJson(json, TunnelRole.Client, out TunnelConfig? parsed);

        Assert.True(result.IsValid);
        Assert.Empty(result.FieldErrors);
        Assert.Null(result.ErrorCode);
        ClientConfig client = Assert.IsType<ClientConfig>(parsed);
        Assert.Single(client.Profiles);

        ConfigValidationResult modelResult = _validator.Validate(client, TunnelRole.Client);
        Assert.True(modelResult.IsValid);
    }

    [Theory]
    [InlineData("10.20.0.10", false)]
    [InlineData("172.16.5.4", false)]
    [InlineData("192.168.100.2", false)]
    [InlineData("fd00::10", true)]
    public void GatewayListener_ValidPrivateAddresses_PassByDefault(string bindAddress, bool ipv6)
    {
        GatewayConfig gateway = LoadGatewayExample() with
        {
            Features = new FeaturesConfig(Ipv6: ipv6)
        };
        gateway = gateway with
        {
            Listener = gateway.Listener with { BindAddress = bindAddress }
        };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.True(result.IsValid);
    }

    [Theory]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", true)]
    public void GatewayListener_LoopbackBind_IsRejectedByDefault_AndAllowedWhenOptedIn(string bindAddress, bool ipv6)
    {
        GatewayConfig gateway = LoadGatewayExample() with
        {
            Features = new FeaturesConfig(Ipv6: ipv6)
        };
        gateway = gateway with
        {
            Listener = gateway.Listener with { BindAddress = bindAddress }
        };

        ConfigValidationResult denied = _validator.Validate(gateway, TunnelRole.Gateway);
        Assert.False(denied.IsValid);
        Assert.Equal(ErrorCode.InvalidConfig, denied.ErrorCode);
        Assert.Contains(denied.FieldErrors, e => e.Field == "/listener/bindAddress");

        var labValidator = new ConfigValidator(new ConfigValidationOptions { AllowLoopbackGatewayBind = true });
        Assert.True(labValidator.Validate(gateway, TunnelRole.Gateway).IsValid);

        ConfigValidationResult viaMethodOption = _validator.Validate(
            gateway,
            TunnelRole.Gateway,
            context: null,
            new ConfigValidationOptions { AllowLoopbackGatewayBind = true });
        Assert.True(viaMethodOption.IsValid);

        ConfigValidationResult viaContextOption = _validator.Validate(
            gateway,
            TunnelRole.Gateway,
            new ConfigValidationContext(FeaturesConfig.DefaultP0 with { Ipv6 = ipv6 }, AllowLoopbackGatewayBind: true));
        Assert.True(viaContextOption.IsValid);
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    [InlineData("*")]
    [InlineData("8.8.8.8")]
    [InlineData("203.0.113.10")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("224.0.0.1")]
    [InlineData("ff02::1")]
    [InlineData("169.254.1.1")]
    [InlineData("fe80::1")]
    [InlineData("10.1")]
    [InlineData("::ffff:10.20.0.10")]
    public void GatewayListener_DisallowedAddresses_FailAtListenerBindAddress(string bindAddress)
    {
        GatewayConfig gateway = LoadGatewayExample() with
        {
            Features = new FeaturesConfig(Ipv6: true)
        };
        gateway = gateway with
        {
            Listener = gateway.Listener with { BindAddress = bindAddress }
        };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Equal(ErrorCode.InvalidConfig, result.ErrorCode);
        Assert.Contains(result.FieldErrors, e => e.Field == "/listener/bindAddress");
    }

    [Fact]
    public void GatewayListener_Ipv6BindWithoutIpv6Feature_Fails()
    {
        GatewayConfig gateway = LoadGatewayExample();
        gateway = gateway with
        {
            Listener = gateway.Listener with { BindAddress = "fd00::10" }
        };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/listener/bindAddress");
    }

    [Fact]
    public void UnknownPropertyInJson_IsRejected()
    {
        JsonObject root = LoadJson("gateway.example.json");
        root["unexpected"] = true;

        ConfigValidationResult result = _validator.ValidateJson(
            Encoding.UTF8.GetBytes(root.ToJsonString()),
            TunnelRole.Gateway,
            out TunnelConfig? parsed);

        Assert.False(result.IsValid);
        Assert.Null(parsed);
        Assert.Equal(ErrorCode.InvalidConfig, result.ErrorCode);
    }

    [Fact]
    public void DuplicateJsonPropertyName_IsRejectedWithExactPointer()
    {
        string raw = File.ReadAllText(Path.Combine(FindRepoRoot(), "config", "gateway.example.json"));
        string withDup = raw.Replace(
            "\"port\": 7443,",
            "\"port\": 7443,\n    \"port\": 7444,",
            StringComparison.Ordinal);

        ConfigValidationResult result = _validator.ValidateJson(
            Encoding.UTF8.GetBytes(withDup),
            TunnelRole.Gateway,
            out TunnelConfig? parsed);

        Assert.False(result.IsValid);
        Assert.Null(parsed);
        Assert.Equal(ErrorCode.InvalidConfig, result.ErrorCode);
        Assert.Contains(result.FieldErrors, e => e.Field == "/listener/port" && e.Message.Contains("Duplicate", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void DuplicateJsonPropertyInsideArrayItem_ReportsIndexedPointer()
    {
        string raw = File.ReadAllText(Path.Combine(FindRepoRoot(), "config", "gateway.example.json"));
        string withDup = raw.Replace(
            "\"host\": \"sql-a.internal.example\",",
            "\"host\": \"sql-a.internal.example\",\n      \"host\": \"sql-a2.internal.example\",",
            StringComparison.Ordinal);

        ConfigValidationResult result = _validator.ValidateJson(
            Encoding.UTF8.GetBytes(withDup),
            TunnelRole.Gateway,
            out TunnelConfig? parsed);

        Assert.False(result.IsValid);
        Assert.Null(parsed);
        Assert.Contains(result.FieldErrors, e => e.Field == "/routes/0/host");
    }

    [Fact]
    public void RoleMismatch_IsRejectedAtRolePointer()
    {
        byte[] clientJson = File.ReadAllBytes(Path.Combine(FindRepoRoot(), "config", "client.example.json"));

        ConfigValidationResult result = _validator.ValidateJson(clientJson, TunnelRole.Gateway, out TunnelConfig? parsed);

        Assert.False(result.IsValid);
        Assert.Null(parsed);
        Assert.Equal(ErrorCode.InvalidConfig, result.ErrorCode);
        Assert.Contains(result.FieldErrors, e => e.Field == "/role");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public void InvalidSchemaVersion_IsRejected(int schemaVersion)
    {
        GatewayConfig gateway = LoadGatewayExample() with { SchemaVersion = schemaVersion };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/schemaVersion");
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(9_007_199_254_740_992L)]
    public void InvalidRevision_IsRejected(long revision)
    {
        GatewayConfig gateway = LoadGatewayExample() with { Revision = revision };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/revision");
    }

    [Theory]
    [InlineData("UPPER")]
    [InlineData("-bad")]
    [InlineData("bad/path")]
    [InlineData("")]
    public void InvalidInstanceId_IsRejected(string instanceId)
    {
        ClientConfig client = LoadClientExample() with { InstanceId = instanceId };

        ConfigValidationResult result = _validator.Validate(client, TunnelRole.Client);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/instanceId");
    }

    [Fact]
    public void OverlappingGatewayAndManagementListeners_Fail()
    {
        GatewayConfig gateway = LoadGatewayExample();
        gateway = gateway with
        {
            Listener = gateway.Listener with { BindAddress = "127.0.0.1", Port = 8787 }
        };

        ConfigValidationResult result = _validator.Validate(
            gateway,
            TunnelRole.Gateway,
            context: null,
            new ConfigValidationOptions { AllowLoopbackGatewayBind = true });

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/listener/port");
    }

    [Fact]
    public void OverlappingClientMappings_EvenWhenDisabled_Fail()
    {
        ClientConfig client = LoadClientExample();
        MappingConfig second = client.Mappings[1] with { LocalPort = 14331, Enabled = false };
        client = client with { Mappings = [client.Mappings[0], second] };

        ConfigValidationResult result = _validator.Validate(client, TunnelRole.Client);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/mappings/1/localPort");
    }

    [Fact]
    public void ClientListener_Ipv4AndIpv6LoopbackOnSamePort_AreDistinctAndValidWhenIpv6Enabled()
    {
        ClientConfig client = LoadClientExample() with
        {
            Features = new FeaturesConfig(Ipv6: true)
        };
        MappingConfig v6Mapping = client.Mappings[1] with { BindAddress = "::1", LocalPort = 14331 };
        client = client with { Mappings = [client.Mappings[0], v6Mapping] };

        ConfigValidationResult result = _validator.Validate(client, TunnelRole.Client);

        Assert.True(result.IsValid);
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    [InlineData("10.20.0.5")]
    public void ClientMapping_NonLoopbackBindAddress_IsRejected(string bindAddress)
    {
        ClientConfig client = LoadClientExample();
        MappingConfig bad = client.Mappings[0] with { BindAddress = bindAddress };
        client = client with { Mappings = [bad, client.Mappings[1]] };

        ConfigValidationResult result = _validator.Validate(client, TunnelRole.Client);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/mappings/0/bindAddress");
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("10.30.0.1/24")]
    [InlineData("fd00:1::1/64")]
    [InlineData("224.0.0.0/24")]
    [InlineData("169.254.0.0/16")]
    public void GatewayAllowedSourceCidrs_InvalidOrNonCanonical_AreRejected(string cidr)
    {
        GatewayConfig gateway = LoadGatewayExample() with
        {
            Features = new FeaturesConfig(Ipv6: true)
        };
        gateway = gateway with
        {
            Listener = gateway.Listener with { AllowedSourceCidrs = [cidr] }
        };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/listener/allowedSourceCidrs/0");
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("10.20.1.5/24")]
    [InlineData("127.0.0.0/8")]
    [InlineData("169.254.1.0/24")]
    [InlineData("224.0.0.0/24")]
    [InlineData("8.8.8.0/24")]
    [InlineData("10.0.0.0/7")]
    public void GatewayRouteAllowedCidrs_DisallowedOrNonCanonical_AreRejected(string cidr)
    {
        GatewayConfig gateway = LoadGatewayExample() with
        {
            Features = new FeaturesConfig(Ipv6: true)
        };
        RouteConfig route = gateway.Routes[0] with { AllowedCidrs = [cidr] };
        gateway = gateway with { Routes = [route, gateway.Routes[1]] };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/routes/0/allowedCidrs/0");
    }

    [Fact]
    public void GatewayRoute_TargetIpLiteralInsideAllowedCidr_Passes()
    {
        GatewayConfig gateway = LoadGatewayExample();
        RouteConfig route = gateway.Routes[0] with
        {
            Host = "10.20.1.50",
            AllowedCidrs = ["10.20.1.0/24"]
        };
        gateway = gateway with { Routes = [route, gateway.Routes[1]] };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.True(result.IsValid);
    }

    [Fact]
    public void GatewayRoute_TargetIpLiteralOutsideAllowedCidr_Fails()
    {
        GatewayConfig gateway = LoadGatewayExample();
        RouteConfig route = gateway.Routes[0] with
        {
            Host = "10.20.2.50",
            AllowedCidrs = ["10.20.1.0/24"]
        };
        gateway = gateway with { Routes = [route, gateway.Routes[1]] };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/routes/0/host");
    }

    [Theory]
    [InlineData("SQL-A.internal.example")]
    [InlineData("https://sql-a.internal.example")]
    [InlineData("*.internal.example")]
    [InlineData("sql-a.internal.example:1433")]
    [InlineData("user@sql-a.internal.example")]
    [InlineData("localhost")]
    [InlineData("127.0.0.1")]
    [InlineData("8.8.8.8")]
    [InlineData("169.254.1.10")]
    public void GatewayRoute_InvalidTargetHost_Fails(string host)
    {
        GatewayConfig gateway = LoadGatewayExample();
        RouteConfig route = gateway.Routes[0] with { Host = host };
        gateway = gateway with { Routes = [route, gateway.Routes[1]] };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/routes/0/host");
    }

    [Fact]
    public void ApprovedSourceAndTargetCidrContext_EnforcesInventory()
    {
        GatewayConfig gateway = LoadGatewayExample();
        var context = new ConfigValidationContext(
            FeaturesConfig.DefaultP0,
            ApprovedSourceCidrs: new HashSet<string>(["10.99.0.0/24"]),
            ApprovedTargetCidrs: new HashSet<string>(["10.99.1.0/24"]));

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway, context);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/listener/allowedSourceCidrs/0");
        Assert.Contains(result.FieldErrors, e => e.Field == "/routes/0/allowedCidrs/0");
    }

    [Fact]
    public void Limits_MaxPerIdentityExceedingMaxSessions_Fails()
    {
        GatewayConfig gateway = LoadGatewayExample();
        gateway = gateway with
        {
            Limits = gateway.Limits with { MaxSessions = 50, MaxPerIdentity = 51 }
        };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/limits/maxPerIdentity");
    }

    [Fact]
    public void Cfg08_ProtectedRouteAndQuota_RequireFlagsAndBounds()
    {
        GatewayConfig gateway = LoadGatewayExample();
        RouteConfig badProtected = gateway.Routes[0] with { Protected = true, Quota = 150 };
        gateway = gateway with { Routes = [badProtected, gateway.Routes[1]] };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/routes/0/protected");
        Assert.Contains(result.FieldErrors, e => e.Field == "/routes/0/quota");

        GatewayConfig validProtected = gateway with
        {
            Features = new FeaturesConfig(ProductionProtection: true, RouteQuota: true),
            Routes = [gateway.Routes[0] with { Protected = true, Quota = 50 }, gateway.Routes[1]]
        };

        Assert.True(_validator.Validate(validProtected, TunnelRole.Gateway).IsValid);
    }

    [Fact]
    public void P2SecondaryGatewayFlag_IsAlwaysRejected()
    {
        ClientConfig client = LoadClientExample() with
        {
            Features = new FeaturesConfig(SecondaryGateway: true)
        };
        var permissiveContext = new ConfigValidationContext(
            new FeaturesConfig(SecondaryGateway: true));

        ConfigValidationResult result = _validator.Validate(client, TunnelRole.Client, permissiveContext);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/features/secondaryGateway");
    }

    [Theory]
    [InlineData("rdpVirtualChannel")]
    [InlineData("secondaryGatewayFailover")]
    [InlineData("agListenerRedirection")]
    [InlineData("secondaryGateway")]
    public void P2JsonFeatureFlags_AreRejected(string flagName)
    {
        JsonObject root = LoadJson("client.example.json");
        root["features"]!.AsObject()[flagName] = true;

        ConfigValidationResult result = _validator.ValidateJson(
            Encoding.UTF8.GetBytes(root.ToJsonString()),
            TunnelRole.Client,
            out TunnelConfig? parsed);

        Assert.False(result.IsValid);
        Assert.Null(parsed);
        Assert.Contains(result.FieldErrors, e => e.Field == $"/features/{flagName}");
    }

    [Fact]
    public void UnsupportedP1FeatureFlag_IsRejectedWhenContextIsDefaultP0()
    {
        ClientConfig client = LoadClientExample() with
        {
            Features = new FeaturesConfig(Drain: true)
        };

        ConfigValidationResult result = _validator.Validate(
            client,
            TunnelRole.Client,
            new ConfigValidationContext(FeaturesConfig.DefaultP0));

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/features/drain");
    }

    [Fact]
    public void MultipleClientProfiles_RequireMultipleGatewaysFeature()
    {
        ClientConfig client = LoadClientExample();
        ProfileConfig second = client.Profiles[0] with { Id = "secondary-gw", Label = "Secondary" };
        client = client with { Profiles = [client.Profiles[0], second] };

        ConfigValidationResult denied = _validator.Validate(client, TunnelRole.Client);
        Assert.False(denied.IsValid);
        Assert.Contains(denied.FieldErrors, e => e.Field == "/profiles");

        ClientConfig allowed = client with
        {
            Features = new FeaturesConfig(MultipleGateways: true)
        };
        Assert.True(_validator.Validate(allowed, TunnelRole.Client).IsValid);
    }

    [Fact]
    public void SecondaryProfileIdOnMapping_IsRejected()
    {
        ClientConfig client = LoadClientExample() with
        {
            Features = new FeaturesConfig(MultipleGateways: true)
        };
        ProfileConfig second = client.Profiles[0] with { Id = "gw-2", Label = "GW 2" };
        MappingConfig mapping = client.Mappings[0] with { SecondaryProfileId = "gw-2" };
        client = client with { Profiles = [client.Profiles[0], second], Mappings = [mapping, client.Mappings[1]] };

        ConfigValidationResult result = _validator.Validate(client, TunnelRole.Client);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/mappings/0/secondaryProfileId");
    }

    [Fact]
    public void WebSocketTransport_RequiresFeatureAndExactPath()
    {
        GatewayConfig gateway = LoadGatewayExample();
        GatewayConfig missingFeature = gateway with
        {
            Listener = gateway.Listener with
            {
                Transport = TransportKind.WebSocket,
                WebSocketPath = Stg1Constants.WebSocketPath
            }
        };

        ConfigValidationResult r1 = _validator.Validate(missingFeature, TunnelRole.Gateway);
        Assert.False(r1.IsValid);
        Assert.Contains(r1.FieldErrors, e => e.Field == "/listener/transport");

        GatewayConfig missingPath = gateway with
        {
            Features = new FeaturesConfig(WebSocket: true),
            Listener = gateway.Listener with
            {
                Transport = TransportKind.WebSocket,
                WebSocketPath = null
            }
        };

        ConfigValidationResult r2 = _validator.Validate(missingPath, TunnelRole.Gateway);
        Assert.False(r2.IsValid);
        Assert.Contains(r2.FieldErrors, e => e.Field == "/listener/webSocketPath");

        GatewayConfig validWss = gateway with
        {
            Features = new FeaturesConfig(WebSocket: true),
            Listener = gateway.Listener with
            {
                Transport = TransportKind.WebSocket,
                WebSocketPath = Stg1Constants.WebSocketPath
            }
        };

        Assert.True(_validator.Validate(validWss, TunnelRole.Gateway).IsValid);
    }

    [Fact]
    public void LocalTrustAcceptedFalse_FailsWhenMappingsActive_PassesWhenDisabled()
    {
        ClientConfig client = LoadClientExample() with { LocalTrustAccepted = false };

        ConfigValidationResult activeResult = _validator.Validate(client, TunnelRole.Client);
        Assert.False(activeResult.IsValid);
        Assert.Contains(activeResult.FieldErrors, e => e.Field == "/localTrustAccepted");

        ClientConfig disabledMappings = client with
        {
            Mappings = client.Mappings.Select(m => m with { Enabled = false }).ToArray()
        };
        Assert.True(_validator.Validate(disabledMappings, TunnelRole.Client).IsValid);
    }

    [Fact]
    public void DuplicateFingerprintAcrossIdentities_CaseInsensitive_IsRejected()
    {
        GatewayConfig gateway = LoadGatewayExample();
        string lowerFp = gateway.Identities[0].Fingerprints[0].ToLowerInvariant();
        IdentityConfig second = new("workstation-02", true, [lowerFp], ["sql-a"]);
        gateway = gateway with { Identities = [gateway.Identities[0], second] };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/identities/1/fingerprints/0");
    }

    [Fact]
    public void DuplicateTrustedRootFingerprint_CaseInsensitive_IsRejected()
    {
        GatewayConfig gateway = LoadGatewayExample();
        string root = gateway.Listener.Trust.TrustedRootFingerprints[0];
        gateway = gateway with
        {
            Listener = gateway.Listener with
            {
                Trust = gateway.Listener.Trust with
                {
                    TrustedRootFingerprints = [root.ToUpperInvariant(), root.ToLowerInvariant()]
                }
            }
        };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/listener/trust/trustedRootFingerprints/1");
    }

    [Fact]
    public void NonOnlineRevocationModeInJson_IsRejected()
    {
        JsonObject root = LoadJson("gateway.example.json");
        root["listener"]!["trust"]!["revocationMode"] = "NoCheck";

        ConfigValidationResult result = _validator.ValidateJson(
            Encoding.UTF8.GetBytes(root.ToJsonString()),
            TunnelRole.Gateway,
            out TunnelConfig? parsed);

        Assert.False(result.IsValid);
        Assert.Null(parsed);
        Assert.Contains(result.FieldErrors, e => e.Field == "/listener/trust/revocationMode");
    }

    [Fact]
    public void IdentityGrantReferencingUnknownRoute_IsRejected()
    {
        GatewayConfig gateway = LoadGatewayExample();
        IdentityConfig bad = gateway.Identities[0] with { AllowedRouteIds = ["sql-a", "missing-route"] };
        gateway = gateway with { Identities = [bad] };

        ConfigValidationResult result = _validator.Validate(gateway, TunnelRole.Gateway);

        Assert.False(result.IsValid);
        Assert.Contains(result.FieldErrors, e => e.Field == "/identities/0/allowedRouteIds/1");
    }

    [Fact]
    public void IdentifiersAndFingerprintsWithTrailingNewline_AreRejected()
    {
        Assert.DoesNotMatch(Stg1Constants.RouteIdRegex(), "sql-a\n");
        Assert.Matches(Stg1Constants.RouteIdRegex(), "sql-a");

        GatewayConfig gateway = LoadGatewayExample();
        GatewayConfig badInstance = gateway with { InstanceId = "default\n" };
        Assert.Contains(_validator.Validate(badInstance, TunnelRole.Gateway).FieldErrors, e => e.Field == "/instanceId");

        GatewayConfig badRoute = gateway with
        {
            Routes = [gateway.Routes[0] with { Id = "sql-a\n" }, gateway.Routes[1]]
        };
        Assert.Contains(_validator.Validate(badRoute, TunnelRole.Gateway).FieldErrors, e => e.Field == "/routes/0/id");

        GatewayConfig badIdentity = gateway with
        {
            Identities =
            [
                gateway.Identities[0] with
                {
                    Id = "workstation-01\n",
                    Fingerprints = [gateway.Identities[0].Fingerprints[0] + "\n"]
                }
            ]
        };
        ConfigValidationResult idRes = _validator.Validate(badIdentity, TunnelRole.Gateway);
        Assert.Contains(idRes.FieldErrors, e => e.Field == "/identities/0/id");
        Assert.Contains(idRes.FieldErrors, e => e.Field == "/identities/0/fingerprints/0");

        ClientConfig client = LoadClientExample();
        ClientConfig badProfileAndMapping = client with
        {
            Profiles = [client.Profiles[0] with { Id = "cloud-vm\n" }],
            Mappings = [client.Mappings[0] with { Id = "sql-a\n", RouteId = "sql-a\n" }]
        };
        ConfigValidationResult cliRes = _validator.Validate(badProfileAndMapping, TunnelRole.Client);
        Assert.Contains(cliRes.FieldErrors, e => e.Field == "/profiles/0/id");
        Assert.Contains(cliRes.FieldErrors, e => e.Field == "/mappings/0/id");
        Assert.Contains(cliRes.FieldErrors, e => e.Field == "/mappings/0/routeId");
    }

    [Fact]
    public void SingleLabelUnqualifiedDnsHost_IsRejectedByDefault_AndAllowedWhenOptedIn()
    {
        GatewayConfig gateway = LoadGatewayExample();
        GatewayConfig singleLabelGw = gateway with
        {
            Routes = [gateway.Routes[0] with { Host = "sqlbox" }, gateway.Routes[1]]
        };

        ConfigValidationResult deniedGw = _validator.Validate(singleLabelGw, TunnelRole.Gateway);
        Assert.False(deniedGw.IsValid);
        Assert.Contains(deniedGw.FieldErrors, e => e.Field == "/routes/0/host");

        ConfigValidationResult allowedGw = _validator.Validate(
            singleLabelGw,
            TunnelRole.Gateway,
            context: null,
            new ConfigValidationOptions { AllowUnqualifiedDnsHosts = true });
        Assert.True(allowedGw.IsValid);

        ClientConfig client = LoadClientExample();
        ClientConfig singleLabelClient = client with
        {
            Profiles = [client.Profiles[0] with { Host = "gwbox", ExpectedServerName = "gwbox" }],
            Mappings = [client.Mappings[0] with { SqlExpectedServerName = "sqlbox" }, client.Mappings[1]]
        };

        ConfigValidationResult deniedClient = _validator.Validate(singleLabelClient, TunnelRole.Client);
        Assert.False(deniedClient.IsValid);
        Assert.Contains(deniedClient.FieldErrors, e => e.Field == "/profiles/0/host");
        Assert.Contains(deniedClient.FieldErrors, e => e.Field == "/profiles/0/expectedServerName");
        Assert.Contains(deniedClient.FieldErrors, e => e.Field == "/mappings/0/sqlExpectedServerName");

        ConfigValidationResult allowedClient = _validator.Validate(
            singleLabelClient,
            TunnelRole.Client,
            context: null,
            new ConfigValidationOptions { AllowUnqualifiedDnsHosts = true });
        Assert.True(allowedClient.IsValid);
    }

    [Fact]
    public void TunnelJsonOptions_ManagementDto_SerializesExplicitNullsWhileDefaultOmitsNulls()
    {
        var payload = new ManagementDtoSample(
            "route-a",
            TunnelRole.Gateway,
            NullableText: null,
            NullableCode: null);

        string dtoJson = JsonSerializer.Serialize(payload, TunnelJsonOptions.ManagementDto);
        string defaultJson = JsonSerializer.Serialize(payload, TunnelJsonOptions.Default);

        using JsonDocument dtoDoc = JsonDocument.Parse(dtoJson);
        Assert.Equal("route-a", dtoDoc.RootElement.GetProperty("id").GetString());
        Assert.Equal("gateway", dtoDoc.RootElement.GetProperty("role").GetString());
        Assert.True(dtoDoc.RootElement.TryGetProperty("nullableText", out JsonElement textEl));
        Assert.Equal(JsonValueKind.Null, textEl.ValueKind);
        Assert.True(dtoDoc.RootElement.TryGetProperty("nullableCode", out JsonElement codeEl));
        Assert.Equal(JsonValueKind.Null, codeEl.ValueKind);

        using JsonDocument defaultDoc = JsonDocument.Parse(defaultJson);
        Assert.False(defaultDoc.RootElement.TryGetProperty("nullableText", out _));
        Assert.False(defaultDoc.RootElement.TryGetProperty("nullableCode", out _));
    }

    private sealed record ManagementDtoSample(
        string Id,
        TunnelRole Role,
        string? NullableText,
        ErrorCode? NullableCode);

    private static GatewayConfig LoadGatewayExample()
    {
        string json = File.ReadAllText(Path.Combine(FindRepoRoot(), "config", "gateway.example.json"));
        return Assert.IsType<GatewayConfig>(JsonSerializer.Deserialize<TunnelConfig>(json, TunnelJsonOptions.Default));
    }

    private static ClientConfig LoadClientExample()
    {
        string json = File.ReadAllText(Path.Combine(FindRepoRoot(), "config", "client.example.json"));
        return Assert.IsType<ClientConfig>(JsonSerializer.Deserialize<TunnelConfig>(json, TunnelJsonOptions.Default));
    }

    private static JsonObject LoadJson(string fileName)
    {
        string json = File.ReadAllText(Path.Combine(FindRepoRoot(), "config", fileName));
        return JsonNode.Parse(json)!.AsObject();
    }

    private static string FindRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "SqlTunnel.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate SqlTunnel.sln.");
    }
}
