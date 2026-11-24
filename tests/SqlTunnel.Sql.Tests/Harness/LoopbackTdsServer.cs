namespace SqlTunnel.Sql.Tests.Harness;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal enum TdsServerTlsMode
{
    None,
    Tds74PreloginTls,
    Tds80StrictTls
}

internal sealed class LoopbackTdsServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stopCts = new();
    private readonly ConcurrentBag<Task> _clientTasks = [];
    private readonly ConcurrentBag<Socket> _activeSockets = [];
    private readonly TdsServerTlsMode _tlsMode;
    private readonly X509Certificate2? _sqlServerCert;
    private readonly string _expectedUser;
    private readonly string _expectedPassword;

    private Task? _acceptTask;
    private int _acceptedConnectionCount;
    private int _attentionReceivedCount;
    private int _abruptDisconnectCount;
    private int _disposed;

    public LoopbackTdsServer(
        TdsServerTlsMode tlsMode = TdsServerTlsMode.None,
        X509Certificate2? sqlServerCert = null,
        string expectedUser = "sql_lab_user",
        string expectedPassword = "StrongLabP@ssw0rd!")
    {
        _tlsMode = tlsMode;
        _sqlServerCert = sqlServerCert;
        _expectedUser = expectedUser;
        _expectedPassword = expectedPassword;

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Endpoint = (IPEndPoint)_listener.LocalEndpoint;
    }

    public IPEndPoint Endpoint { get; }
    public int AcceptedConnectionCount => Volatile.Read(ref _acceptedConnectionCount);
    public int AttentionReceivedCount => Volatile.Read(ref _attentionReceivedCount);
    public int AbruptDisconnectCount => Volatile.Read(ref _abruptDisconnectCount);

    public ConcurrentQueue<TdsLogin7Info> ObservedLogins { get; } = new();
    public ConcurrentQueue<string> CommittedMarkers { get; } = new();
    public ConcurrentQueue<string> RolledBackMarkers { get; } = new();
    public ConcurrentQueue<byte[]> ObservedSspiTokens { get; } = new();

    public bool SimulateServerResetOnQuery { get; set; }

    public void Start()
    {
        _acceptTask = AcceptLoopAsync(_stopCts.Token);
    }

    public void ForceCloseAllClientSockets()
    {
        foreach (Socket s in _activeSockets)
        {
            try
            {
                s.Close(0);
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stopCts.CancelAsync();
        _listener.Stop();
        ForceCloseAllClientSockets();

        if (_acceptTask is not null)
        {
            try
            {
                await _acceptTask.WaitAsync(TimeSpan.FromSeconds(3));
            }
            catch (OperationCanceledException)
            {
            }
            catch (TimeoutException)
            {
            }
        }

        if (!_clientTasks.IsEmpty)
        {
            try
            {
                await Task.WhenAll(_clientTasks).WaitAsync(TimeSpan.FromSeconds(3));
            }
            catch (OperationCanceledException)
            {
            }
            catch (TimeoutException)
            {
            }
        }

        _stopCts.Dispose();
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                Socket clientSocket = await _listener.AcceptSocketAsync(ct);
                clientSocket.NoDelay = true;
                Interlocked.Increment(ref _acceptedConnectionCount);
                _activeSockets.Add(clientSocket);
                _clientTasks.Add(HandleClientAsync(clientSocket, ct));
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
        }
    }

    private async Task HandleClientAsync(Socket socket, CancellationToken ct)
    {
        var uncommittedMarkers = new List<string>();
        bool inTransaction = false;

        try
        {
            await using var networkStream = new NetworkStream(socket, ownsSocket: true);
            Stream activeStream = networkStream;
            SslStream? innerSsl = null;

            if (_tlsMode == TdsServerTlsMode.Tds80StrictTls)
            {
                innerSsl = new SslStream(networkStream, leaveInnerStreamOpen: false);
                await innerSsl.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _sqlServerCert ?? throw new InvalidOperationException("SQL cert required."),
                        ClientCertificateRequired = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                    },
                    ct);
                activeStream = innerSsl;
            }

            // 1. Prelogin
            TdsMessage? preloginMsg = await TdsProtocol.ReadMessageAsync(activeStream, ct);
            if (preloginMsg is null)
            {
                return;
            }

            if (preloginMsg.Type != TdsPacketType.Prelogin)
            {
                throw new InvalidDataException($"Expected Prelogin, got {preloginMsg.Type}.");
            }

            TdsPreloginInfo prelogin = TdsProtocol.ParsePreloginPayload(preloginMsg.Payload);
            TdsEncryptionOption replyEncryption = _tlsMode == TdsServerTlsMode.Tds74PreloginTls
                ? TdsEncryptionOption.EncryptOn
                : TdsEncryptionOption.EncryptNotSup;

            byte[] preloginReply = TdsProtocol.BuildPreloginPayload(replyEncryption, prelogin.MarsEnabled);
            await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, preloginReply, preloginMsg.Spid, cancellationToken: ct);

            // 2. TDS 7.4 Prelogin-encapsulated TLS handshake if configured (TLS 1.2 symmetric 4-flight handshake)
            if (_tlsMode == TdsServerTlsMode.Tds74PreloginTls)
            {
                var preloginTlsWrapper = new TdsPreloginTlsStream(networkStream, isServer: true);
                innerSsl = new SslStream(preloginTlsWrapper, leaveInnerStreamOpen: false);
                await innerSsl.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _sqlServerCert ?? throw new InvalidOperationException("SQL cert required."),
                        ClientCertificateRequired = false,
                        EnabledSslProtocols = SslProtocols.Tls12,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                    },
                    ct);
                preloginTlsWrapper.CompleteHandshake();
                activeStream = innerSsl;
            }

            // 3. Login7 (and optional SSPI)
            TdsMessage? loginMsg = await TdsProtocol.ReadMessageAsync(activeStream, ct);
            if (loginMsg is null)
            {
                return;
            }

            if (loginMsg.Type == TdsPacketType.SspiMessage)
            {
                ObservedSspiTokens.Enqueue(loginMsg.Payload);
                byte[] sspiErr = TdsProtocol.BuildErrorResponse(18452, "SSPI token rejected by isolated lab server (no AD domain).");
                await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, sspiErr, cancellationToken: ct);
                return;
            }

            if (loginMsg.Type != TdsPacketType.Login7)
            {
                throw new InvalidDataException($"Expected Login7, got {loginMsg.Type}.");
            }

            TdsLogin7Info login = TdsProtocol.ParseLogin7Payload(loginMsg.Payload);
            ObservedLogins.Enqueue(login);

            if (login.IntegratedSecurity)
            {
                byte[] err = TdsProtocol.BuildErrorResponse(18452, "Windows Integrated Auth requires domain-joined Kerberos SPN qualification.");
                await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, err, cancellationToken: ct);
                return;
            }

            if (!string.Equals(login.UserName, _expectedUser, StringComparison.Ordinal) ||
                !string.Equals(login.Password, _expectedPassword, StringComparison.Ordinal))
            {
                byte[] err = TdsProtocol.BuildErrorResponse(18456, $"Login failed for user '{login.UserName}'.");
                await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, err, cancellationToken: ct);
                return;
            }

            byte[] loginAck = TdsProtocol.BuildLoginAckResponse(string.IsNullOrWhiteSpace(login.Database) ? "master" : login.Database);
            await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, loginAck, spid: 51, cancellationToken: ct);

            // 4. Route to MARS SMP loop or standard sequential TDS session loop
            if (prelogin.MarsEnabled)
            {
                await RunMarsSessionLoopAsync(activeStream, ct);
            }
            else
            {
                await RunStandardSessionLoopAsync(socket, activeStream, uncommittedMarkers, v => inTransaction = v, () => inTransaction, ct);
            }

            if (innerSsl is not null)
            {
                await innerSsl.DisposeAsync();
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or EndOfStreamException or OperationCanceledException)
        {
            Interlocked.Increment(ref _abruptDisconnectCount);
            if (inTransaction && uncommittedMarkers.Count > 0)
            {
                foreach (string marker in uncommittedMarkers)
                {
                    RolledBackMarkers.Enqueue($"ABORTED:{marker}");
                }

                uncommittedMarkers.Clear();
            }
        }
    }

    private async Task RunStandardSessionLoopAsync(
        Socket socket,
        Stream activeStream,
        List<string> uncommittedMarkers,
        Action<bool> setInTransaction,
        Func<bool> getInTransaction,
        CancellationToken ct)
    {
        CancellationTokenSource? activeQueryCts = null;
        Task? activeQueryTask = null;
        var writeLock = new SemaphoreSlim(1, 1);

        try
        {
            while (!ct.IsCancellationRequested)
            {
                TdsPacket? firstPacket = await TdsProtocol.ReadPacketAsync(activeStream, ct);
                if (firstPacket is null)
                {
                    break;
                }

                if (firstPacket.Type == TdsPacketType.Attention)
                {
                    Interlocked.Increment(ref _attentionReceivedCount);
                    if (activeQueryCts is not null)
                    {
                        await activeQueryCts.CancelAsync();
                        if (activeQueryTask is not null)
                        {
                            await activeQueryTask;
                        }
                    }

                    await writeLock.WaitAsync(ct);
                    try
                    {
                        byte[] attnAck = TdsProtocol.BuildDoneResponse(TdsProtocol.DoneAttn | TdsProtocol.DoneFinal);
                        await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, attnAck, firstPacket.Spid, cancellationToken: ct);
                    }
                    finally
                    {
                        writeLock.Release();
                    }

                    continue;
                }

                if (firstPacket.Type == TdsPacketType.BulkLoadBcp)
                {
                    // Stream arbitrary bulk packets via IncrementalHash without buffering full stream in RAM.
                    using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    long totalPayloadBytes = 0;
                    TdsPacket? current = firstPacket;
                    while (current is not null)
                    {
                        hasher.AppendData(current.Payload);
                        totalPayloadBytes += current.Payload.Length;
                        if ((current.Status & TdsPacketStatus.EndOfMessage) != 0)
                        {
                            break;
                        }

                        current = await TdsProtocol.ReadPacketAsync(activeStream, ct);
                    }

                    string shaHex = Convert.ToHexString(hasher.GetHashAndReset());
                    byte[] result = TdsProtocol.BuildSingleColumnResultSet("BulkSummary", [$"{totalPayloadBytes}:{shaHex}"]);
                    await writeLock.WaitAsync(ct);
                    try
                    {
                        await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, result, firstPacket.Spid, cancellationToken: ct);
                    }
                    finally
                    {
                        writeLock.Release();
                    }

                    continue;
                }

                // Reassemble full multi-packet message for SqlBatch / TransactionManager / SSPI
                byte[] fullPayload;
                if ((firstPacket.Status & TdsPacketStatus.EndOfMessage) != 0)
                {
                    fullPayload = firstPacket.Payload;
                }
                else
                {
                    using var ms = new MemoryStream();
                    ms.Write(firstPacket.Payload);
                    while (true)
                    {
                        TdsPacket? next = await TdsProtocol.ReadPacketAsync(activeStream, ct);
                        if (next is null)
                        {
                            throw new EndOfStreamException("Incomplete TDS message.");
                        }

                        ms.Write(next.Payload);
                        if ((next.Status & TdsPacketStatus.EndOfMessage) != 0)
                        {
                            break;
                        }
                    }

                    fullPayload = ms.ToArray();
                }

                if (firstPacket.Type == TdsPacketType.TransactionManager)
                {
                    ushort tmType = BinaryPrimitives.ReadUInt16LittleEndian(fullPayload);
                    if (tmType == TdsProtocol.TmBeginXact)
                    {
                        setInTransaction(true);
                    }
                    else if (tmType == TdsProtocol.TmCommitXact)
                    {
                        foreach (string marker in uncommittedMarkers)
                        {
                            CommittedMarkers.Enqueue(marker);
                        }

                        uncommittedMarkers.Clear();
                        setInTransaction(false);
                    }
                    else if (tmType == TdsProtocol.TmRollbackXact)
                    {
                        foreach (string marker in uncommittedMarkers)
                        {
                            RolledBackMarkers.Enqueue(marker);
                        }

                        uncommittedMarkers.Clear();
                        setInTransaction(false);
                    }

                    await writeLock.WaitAsync(ct);
                    try
                    {
                        byte[] done = TdsProtocol.BuildDoneResponse(TdsProtocol.DoneFinal);
                        await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, done, firstPacket.Spid, cancellationToken: ct);
                    }
                    finally
                    {
                        writeLock.Release();
                    }

                    continue;
                }

                if (firstPacket.Type == TdsPacketType.SqlBatch)
                {
                    string sql = TdsProtocol.ParseSqlBatchPayload(fullPayload).Trim();

                    if (SimulateServerResetOnQuery)
                    {
                        socket.Close(0);
                        return;
                    }

                    if (sql.StartsWith("WAITFOR DELAY", StringComparison.OrdinalIgnoreCase))
                    {
                        activeQueryCts?.Dispose();
                        activeQueryCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        CancellationToken queryToken = activeQueryCts.Token;
                        activeQueryTask = Task.Run(async () =>
                        {
                            try
                            {
                                await Task.Delay(TimeSpan.FromSeconds(30), queryToken);
                                byte[] reply = TdsProtocol.BuildSingleColumnResultSet("Wait", ["COMPLETED"]);
                                await writeLock.WaitAsync(queryToken);
                                try
                                {
                                    await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, reply, firstPacket.Spid, cancellationToken: queryToken);
                                }
                                finally
                                {
                                    writeLock.Release();
                                }
                            }
                            catch (OperationCanceledException)
                            {
                            }
                        }, CancellationToken.None);
                        continue;
                    }

                    if (sql.StartsWith("INSERT_MARKER ", StringComparison.OrdinalIgnoreCase))
                    {
                        string marker = sql["INSERT_MARKER ".Length..].Trim();
                        if (getInTransaction())
                        {
                            uncommittedMarkers.Add(marker);
                        }
                        else
                        {
                            CommittedMarkers.Enqueue(marker);
                        }

                        byte[] done = TdsProtocol.BuildDoneResponse(TdsProtocol.DoneFinal | TdsProtocol.DoneCount, 1);
                        await writeLock.WaitAsync(ct);
                        try
                        {
                            await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, done, firstPacket.Spid, cancellationToken: ct);
                        }
                        finally
                        {
                            writeLock.Release();
                        }

                        continue;
                    }

                    if (sql.StartsWith("STREAM_DOWN ", StringComparison.OrdinalIgnoreCase) &&
                        long.TryParse(sql["STREAM_DOWN ".Length..].Trim(), out long totalDownBytes) &&
                        totalDownBytes > 0)
                    {
                        await writeLock.WaitAsync(ct);
                        try
                        {
                            const int chunkPayloadMax = 32 * 1024 - TdsProtocol.HeaderLength;
                            byte[] chunk = new byte[chunkPayloadMax];
                            long remaining = totalDownBytes;
                            byte pktId = 1;
                            long offset = 0;

                            while (remaining > 0)
                            {
                                int take = (int)Math.Min(chunkPayloadMax, remaining);
                                for (int i = 0; i < take; i++)
                                {
                                    chunk[i] = (byte)(((offset + i) * 31 + 17) & 0xFF);
                                }

                                bool isLast = remaining - take == 0;
                                TdsPacketStatus status = isLast ? TdsPacketStatus.EndOfMessage : TdsPacketStatus.Normal;
                                byte[] packet = TdsProtocol.EncodePacket(
                                    TdsPacketType.TabularResult,
                                    status,
                                    chunk.AsSpan(0, take),
                                    firstPacket.Spid,
                                    pktId++);
                                await activeStream.WriteAsync(packet, ct);
                                remaining -= take;
                                offset += take;
                            }

                            await activeStream.FlushAsync(ct);
                        }
                        finally
                        {
                            writeLock.Release();
                        }

                        continue;
                    }

                    if (sql.StartsWith("SELECT LARGE_ROWSET ", StringComparison.OrdinalIgnoreCase) &&
                        int.TryParse(sql["SELECT LARGE_ROWSET ".Length..].Trim(), out int count))
                    {
                        var rows = new List<string>(count);
                        for (int i = 0; i < count; i++)
                        {
                            rows.Add($"ROW-{i:D6}-0123456789ABCDEF");
                        }

                        byte[] result = TdsProtocol.BuildSingleColumnResultSet("RowData", rows);
                        await writeLock.WaitAsync(ct);
                        try
                        {
                            await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, result, firstPacket.Spid, cancellationToken: ct);
                        }
                        finally
                        {
                            writeLock.Release();
                        }

                        continue;
                    }

                    byte[] genericResult = sql.Equals("SELECT @@VERSION", StringComparison.OrdinalIgnoreCase)
                        ? TdsProtocol.BuildSingleColumnResultSet("Version", ["Microsoft SQL Server 2022 (Lab TDS 7.4)"])
                        : TdsProtocol.BuildSingleColumnResultSet("Result", [$"ECHO:{sql}"]);

                    await writeLock.WaitAsync(ct);
                    try
                    {
                        await TdsProtocol.WriteMessageAsync(activeStream, TdsPacketType.TabularResult, genericResult, firstPacket.Spid, cancellationToken: ct);
                    }
                    finally
                    {
                        writeLock.Release();
                    }
                }
            }
        }
        finally
        {
            if (activeQueryCts is not null)
            {
                await activeQueryCts.CancelAsync();
                activeQueryCts.Dispose();
            }

            if (activeQueryTask is not null)
            {
                try
                {
                    await activeQueryTask;
                }
                catch (OperationCanceledException)
                {
                }
            }

            writeLock.Dispose();
        }
    }

    private static async Task RunMarsSessionLoopAsync(Stream activeStream, CancellationToken ct)
    {
        var writeLock = new SemaphoreSlim(1, 1);
        var activeSubSessions = new ConcurrentDictionary<ushort, uint>();
        var workerTasks = new ConcurrentBag<Task>();

        try
        {
            while (!ct.IsCancellationRequested)
            {
                SmpFrame? frame = await TdsProtocol.ReadSmpFrameAsync(activeStream, ct);
                if (frame is null)
                {
                    break;
                }

                if ((frame.Flags & SmpFlags.Syn) != 0)
                {
                    activeSubSessions[frame.SessionId] = 0;
                    await writeLock.WaitAsync(ct);
                    try
                    {
                        await TdsProtocol.WriteSmpFrameAsync(
                            activeStream,
                            new SmpFrame(SmpFlags.Ack, frame.SessionId, 0, 4, []),
                            ct);
                    }
                    finally
                    {
                        writeLock.Release();
                    }

                    continue;
                }

                if ((frame.Flags & SmpFlags.Fin) != 0)
                {
                    activeSubSessions.TryRemove(frame.SessionId, out _);
                    await writeLock.WaitAsync(ct);
                    try
                    {
                        await TdsProtocol.WriteSmpFrameAsync(
                            activeStream,
                            new SmpFrame(SmpFlags.Fin | SmpFlags.Ack, frame.SessionId, 0, 4, []),
                            ct);
                    }
                    finally
                    {
                        writeLock.Release();
                    }

                    continue;
                }

                if ((frame.Flags & SmpFlags.Data) != 0)
                {
                    workerTasks.Add(Task.Run(async () =>
                    {
                        using var payloadStream = new MemoryStream(frame.Payload);
                        TdsMessage? innerTds = await TdsProtocol.ReadMessageAsync(payloadStream, ct);
                        if (innerTds is null || innerTds.Type != TdsPacketType.SqlBatch)
                        {
                            return;
                        }

                        string sql = TdsProtocol.ParseSqlBatchPayload(innerTds.Payload).Trim();

                        // Parse "MARS_STREAM <tag> <rows> <delayMs>" so multiple concurrent sessions interleave chunks!
                        string tag = sql;
                        int rowCount = 10;
                        int delayMs = 2;
                        string[] parts = sql.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 4 && parts[0].Equals("MARS_STREAM", StringComparison.OrdinalIgnoreCase))
                        {
                            tag = parts[1];
                            _ = int.TryParse(parts[2], out rowCount);
                            _ = int.TryParse(parts[3], out delayMs);
                        }

                        var rows = new List<string>(rowCount);
                        for (int i = 0; i < rowCount; i++)
                        {
                            rows.Add($"SID={frame.SessionId}:TAG={tag}:ROW={i:D4}");
                        }

                        byte[] tdsResult = TdsProtocol.BuildSingleColumnResultSet("MarsRow", rows);
                        byte[] tdsPacket = TdsProtocol.EncodePacket(
                            TdsPacketType.TabularResult,
                            TdsPacketStatus.EndOfMessage,
                            tdsResult,
                            spid: frame.SessionId);

                        // Split response across multiple SMP DATA frames to force real interleaving across active SIDs.
                        int chunkSize = Math.Max(32, tdsPacket.Length / 4);
                        int offset = 0;
                        while (offset < tdsPacket.Length)
                        {
                            int len = Math.Min(chunkSize, tdsPacket.Length - offset);
                            byte[] slice = tdsPacket.AsSpan(offset, len).ToArray();
                            uint nextSeq = activeSubSessions.AddOrUpdate(frame.SessionId, 1, static (_, prev) => prev + 1);

                            await writeLock.WaitAsync(ct);
                            try
                            {
                                await TdsProtocol.WriteSmpFrameAsync(
                                    activeStream,
                                    new SmpFrame(SmpFlags.Data, frame.SessionId, nextSeq, 4, slice),
                                    ct);
                            }
                            finally
                            {
                                writeLock.Release();
                            }

                            offset += len;
                            if (delayMs > 0)
                            {
                                await Task.Delay(delayMs, ct);
                            }
                        }
                    }, ct));
                }
            }

            if (!workerTasks.IsEmpty)
            {
                await Task.WhenAll(workerTasks);
            }
        }
        finally
        {
            writeLock.Dispose();
        }
    }
}
