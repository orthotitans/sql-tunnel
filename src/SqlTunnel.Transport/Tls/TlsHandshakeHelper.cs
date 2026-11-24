namespace SqlTunnel.Transport.Tls;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;

internal static class TlsHandshakeHelper
{
    public const SslProtocols AllowedTlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;

    public static bool IsAllowedTlsProtocol(SslProtocols protocol) =>
        protocol is SslProtocols.Tls12 or SslProtocols.Tls13;

    public static async Task<TlsSessionResult> AuthenticateServerAsync(
        Socket clientSocket,
        X509Certificate2 serverCertificate,
        TrustConfig trust,
        LimitsConfig limits,
        TransportKind transport,
        SslApplicationProtocol? requiredAlpn,
        TlsTransportServerOptions options,
        CancellationToken cancellationToken)
    {
        var remoteEndPoint = (IPEndPoint)clientSocket.RemoteEndPoint!;
        SocketConfiguration.ConfigureTcpOptions(clientSocket, limits);

        var networkStream = new NetworkStream(clientSocket, ownsSocket: false);
        try
        {
            return await AuthenticateServerStreamAsync(
                networkStream,
                remoteEndPoint,
                serverCertificate,
                trust,
                limits,
                transport,
                requiredAlpn,
                options,
                abortOnTimeout: () => SocketConfiguration.AbortSocket(clientSocket),
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            clientSocket.Dispose();
            throw;
        }
    }

    internal static async Task<TlsSessionResult> AuthenticateServerStreamAsync(
        Stream innerStream,
        IPEndPoint remoteEndPoint,
        X509Certificate2 serverCertificate,
        TrustConfig trust,
        LimitsConfig limits,
        TransportKind transport,
        SslApplicationProtocol? requiredAlpn,
        TlsTransportServerOptions options,
        Action? abortOnTimeout,
        CancellationToken cancellationToken)
    {
        IPAddress remoteIp = SourceCidrFilter.NormalizeAddress(remoteEndPoint.Address);
        int remotePort = remoteEndPoint.Port;

        var validationContext = new PeerCertificateValidationContext(
            IsServerSide: true,
            ExpectedServerName: null,
            Trust: trust,
            RemoteAddress: remoteIp,
            RemotePort: remotePort,
            Transport: transport);

        var sslStream = new SslStream(
            innerStream,
            leaveInnerStreamOpen: false,
            (sender, cert, chain, errors) =>
            {
                X509Certificate2? typedCert = cert as X509Certificate2 ?? (cert is not null ? new X509Certificate2(cert) : null);
                try
                {
                    return options.PeerCertificateValidator(typedCert, chain, errors, validationContext);
                }
                finally
                {
                    if (typedCert is not null && !ReferenceEquals(typedCert, cert))
                    {
                        typedCert.Dispose();
                    }
                }
            });

        TimeSpan handshakeTimeout = options.HandshakeTimeout ?? TimeSpan.FromSeconds(limits.HandshakeSeconds);
        using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshakeCts.CancelAfter(handshakeTimeout);

        bool authenticated = false;
        CancellationTokenRegistration abortReg = default;
        try
        {
            if (abortOnTimeout is not null)
            {
                abortReg = handshakeCts.Token.Register(static a => ((Action)a!).Invoke(), abortOnTimeout);
            }

            var authOptions = new SslServerAuthenticationOptions
            {
                ServerCertificateContext = SslStreamCertificateContext.Create(
                    serverCertificate,
                    additionalCertificates: null,
                    offline: true),
                ClientCertificateRequired = true,
                EnabledSslProtocols = AllowedTlsProtocols,
                CertificateRevocationCheckMode = X509RevocationMode.Online,
                ApplicationProtocols = requiredAlpn.HasValue ? [requiredAlpn.Value] : null
            };

            await sslStream.AuthenticateAsServerAsync(authOptions, handshakeCts.Token).ConfigureAwait(false);
            await abortReg.DisposeAsync().ConfigureAwait(false);
            abortReg = default;

            if (!sslStream.IsAuthenticated || !sslStream.IsMutuallyAuthenticated || sslStream.RemoteCertificate is null)
            {
                throw new TransportException(
                    ErrorCode.TlsValidationFailed,
                    "Mutual TLS authentication failed: verified client certificate is required.");
            }

            if (!IsAllowedTlsProtocol(sslStream.SslProtocol))
            {
                throw new TransportException(
                    ErrorCode.TlsValidationFailed,
                    $"Negotiated TLS protocol '{sslStream.SslProtocol}' is not allowed.");
            }

            if (requiredAlpn.HasValue && sslStream.NegotiatedApplicationProtocol != requiredAlpn.Value)
            {
                throw new TransportException(
                    ErrorCode.TlsValidationFailed,
                    "Required ALPN protocol was not negotiated.");
            }

            var peerCert = new X509Certificate2(sslStream.RemoteCertificate);
            string? peerIdentityId = options.IdentityResolver?.Invoke(peerCert);
            authenticated = true;

            return new TlsSessionResult(
                sslStream,
                peerCert,
                peerIdentityId,
                remoteIp,
                remotePort,
                sslStream.SslProtocol,
                sslStream.NegotiatedApplicationProtocol.ToString());
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && handshakeCts.IsCancellationRequested)
        {
            throw new TransportException(ErrorCode.TlsValidationFailed, "TLS server handshake timed out.", ex);
        }
        catch (AuthenticationException ex)
        {
            throw new TransportException(ErrorCode.TlsValidationFailed, $"TLS server authentication failed: {ex.Message}", ex);
        }
        finally
        {
            await abortReg.DisposeAsync().ConfigureAwait(false);
            if (!authenticated)
            {
                await sslStream.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public static async Task<(Socket Socket, TlsSessionResult Session)> ConnectAndAuthenticateClientAsync(
        ProfileConfig profile,
        IPAddress? resolvedGatewayAddress,
        LimitsConfig limits,
        TransportKind transport,
        SslApplicationProtocol? requiredAlpn,
        TlsTransportClientOptions options,
        CancellationToken cancellationToken)
    {
        X509Certificate2 clientCert = options.CertificateResolver(profile.Certificate);
        if (!clientCert.HasPrivateKey)
        {
            throw new TransportException(
                ErrorCode.TlsValidationFailed,
                $"Client certificate '{profile.Certificate.FingerprintSha256}' has no accessible private key.");
        }

        EndPoint targetEndPoint = SocketConfiguration.ResolveTargetEndPoint(profile.Host, profile.Port, resolvedGatewayAddress);
        Socket socket = SocketConfiguration.CreateClientSocket(targetEndPoint);

        TimeSpan connectTimeout = options.ConnectTimeout ?? TimeSpan.FromSeconds(limits.ClientSetupSeconds);
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(connectTimeout);

        bool completed = false;
        try
        {
            try
            {
                await socket.ConnectAsync(targetEndPoint, connectCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && connectCts.IsCancellationRequested)
            {
                throw new TransportException(ErrorCode.GatewayUnreachable, "Gateway TCP connect timed out.", ex);
            }
            catch (SocketException ex)
            {
                throw new TransportException(
                    ErrorCode.GatewayUnreachable,
                    $"Failed to connect to gateway {profile.Host}:{profile.Port}: {ex.Message}",
                    ex);
            }

            SocketConfiguration.ConfigureTcpOptions(socket, limits);

            var remoteEndPoint = (IPEndPoint)socket.RemoteEndPoint!;
            var networkStream = new NetworkStream(socket, ownsSocket: false);
            TlsSessionResult session = await AuthenticateClientStreamAsync(
                networkStream,
                remoteEndPoint,
                profile,
                clientCert,
                limits,
                transport,
                requiredAlpn,
                options,
                abortOnTimeout: () => SocketConfiguration.AbortSocket(socket),
                connectCts.Token).ConfigureAwait(false);

            completed = true;
            return (socket, session);
        }
        finally
        {
            if (!completed)
            {
                socket.Dispose();
            }
        }
    }

    internal static async Task<TlsSessionResult> AuthenticateClientStreamAsync(
        Stream innerStream,
        IPEndPoint remoteEndPoint,
        ProfileConfig profile,
        X509Certificate2 clientCert,
        LimitsConfig limits,
        TransportKind transport,
        SslApplicationProtocol? requiredAlpn,
        TlsTransportClientOptions options,
        Action? abortOnTimeout,
        CancellationToken cancellationToken)
    {
        IPAddress remoteIp = SourceCidrFilter.NormalizeAddress(remoteEndPoint.Address);
        int remotePort = remoteEndPoint.Port;

        var validationContext = new PeerCertificateValidationContext(
            IsServerSide: false,
            ExpectedServerName: profile.ExpectedServerName,
            Trust: profile.Trust,
            RemoteAddress: remoteIp,
            RemotePort: remotePort,
            Transport: transport);

        var sslStream = new SslStream(
            innerStream,
            leaveInnerStreamOpen: false,
            (sender, cert, chain, errors) =>
            {
                X509Certificate2? typedCert = cert as X509Certificate2 ?? (cert is not null ? new X509Certificate2(cert) : null);
                try
                {
                    return options.PeerCertificateValidator(typedCert, chain, errors, validationContext);
                }
                finally
                {
                    if (typedCert is not null && !ReferenceEquals(typedCert, cert))
                    {
                        typedCert.Dispose();
                    }
                }
            });

        TimeSpan handshakeTimeout = options.HandshakeTimeout ?? TimeSpan.FromSeconds(limits.HandshakeSeconds);
        using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshakeCts.CancelAfter(handshakeTimeout);

        bool completed = false;
        CancellationTokenRegistration abortReg = default;
        try
        {
            if (abortOnTimeout is not null)
            {
                abortReg = handshakeCts.Token.Register(static a => ((Action)a!).Invoke(), abortOnTimeout);
            }

            try
            {
                var authOptions = new SslClientAuthenticationOptions
                {
                    TargetHost = profile.ExpectedServerName,
                    ClientCertificates = new X509CertificateCollection { clientCert },
                    EnabledSslProtocols = AllowedTlsProtocols,
                    CertificateRevocationCheckMode = X509RevocationMode.Online,
                    ApplicationProtocols = requiredAlpn.HasValue ? [requiredAlpn.Value] : null,
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => clientCert
                };

                await sslStream.AuthenticateAsClientAsync(authOptions, handshakeCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && handshakeCts.IsCancellationRequested)
            {
                throw new TransportException(ErrorCode.TlsValidationFailed, "TLS client handshake timed out.", ex);
            }
            catch (AuthenticationException ex)
            {
                throw new TransportException(ErrorCode.TlsValidationFailed, $"TLS client authentication failed: {ex.Message}", ex);
            }
            catch (IOException ex)
            {
                throw new TransportException(ErrorCode.TlsValidationFailed, $"TLS handshake aborted by peer: {ex.Message}", ex);
            }

            await abortReg.DisposeAsync().ConfigureAwait(false);
            abortReg = default;

            if (!sslStream.IsAuthenticated || sslStream.RemoteCertificate is null)
            {
                throw new TransportException(ErrorCode.TlsValidationFailed, "Server TLS authentication did not complete.");
            }

            if (!IsAllowedTlsProtocol(sslStream.SslProtocol))
            {
                throw new TransportException(
                    ErrorCode.TlsValidationFailed,
                    $"Negotiated TLS protocol '{sslStream.SslProtocol}' is not allowed.");
            }

            if (requiredAlpn.HasValue && sslStream.NegotiatedApplicationProtocol != requiredAlpn.Value)
            {
                throw new TransportException(
                    ErrorCode.TlsValidationFailed,
                    "Required ALPN protocol was not negotiated.");
            }

            var peerCert = new X509Certificate2(sslStream.RemoteCertificate);
            string? peerIdentityId = options.IdentityResolver?.Invoke(peerCert);
            completed = true;
            return new TlsSessionResult(
                sslStream,
                peerCert,
                peerIdentityId,
                remoteIp,
                remotePort,
                sslStream.SslProtocol,
                sslStream.NegotiatedApplicationProtocol.ToString());
        }
        finally
        {
            await abortReg.DisposeAsync().ConfigureAwait(false);
            if (!completed)
            {
                await sslStream.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    internal sealed record TlsSessionResult(
        SslStream SslStream,
        X509Certificate2 PeerCertificate,
        string? PeerIdentityId,
        IPAddress RemoteAddress,
        int RemotePort,
        SslProtocols NegotiatedProtocol,
        string NegotiatedApplicationProtocol);
}
