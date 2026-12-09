namespace SqlTunnel.Sql.Tests.Harness;

using System.Buffers.Binary;
using System.IO;
using System.Text;

internal enum TdsPacketType : byte
{
    SqlBatch = 0x01,
    RpcRequest = 0x03,
    TabularResult = 0x04,
    Attention = 0x06,
    BulkLoadBcp = 0x07,
    TransactionManager = 0x0E,
    Login7 = 0x10,
    SspiMessage = 0x11,
    Prelogin = 0x12,
    SmpFrame = 0x53
}

[Flags]
internal enum TdsPacketStatus : byte
{
    Normal = 0x00,
    EndOfMessage = 0x01,
    IgnoreEvent = 0x02,
    ResetConnection = 0x08
}

internal enum TdsEncryptionOption : byte
{
    EncryptOff = 0x00,
    EncryptOn = 0x01,
    EncryptNotSup = 0x02,
    EncryptReq = 0x03
}

[Flags]
internal enum SmpFlags : byte
{
    Syn = 0x01,
    Ack = 0x02,
    Fin = 0x04,
    Data = 0x08
}

internal sealed record TdsPacket(
    TdsPacketType Type,
    TdsPacketStatus Status,
    ushort Spid,
    byte PacketId,
    byte[] Payload,
    byte[] RawBytes);

internal sealed record TdsMessage(
    TdsPacketType Type,
    ushort Spid,
    byte[] Payload,
    byte[] RawWireBytes);

internal sealed record SmpFrame(
    SmpFlags Flags,
    ushort SessionId,
    uint SequenceNumber,
    uint Window,
    byte[] Payload);

internal sealed record TdsPreloginInfo(
    Version Version,
    TdsEncryptionOption Encryption,
    string InstanceName,
    bool MarsEnabled);

internal sealed record TdsLogin7Info(
    string HostName,
    string UserName,
    string Password,
    string AppName,
    string ServerName,
    string Database,
    bool IntegratedSecurity);

internal static class TdsProtocol
{
    public const int HeaderLength = 8;
    public const int DefaultPacketSize = 4096;
    public const int MaxPayloadPerPacket = DefaultPacketSize - HeaderLength;
    public const int SmpHeaderLength = 16;

    // TDS Tabular Result token types
    public const byte TokenError = 0xAA;
    public const byte TokenLoginAck = 0xAD;
    public const byte TokenEnvChange = 0xE3;
    public const byte TokenColMetaData = 0x81;
    public const byte TokenRow = 0xD1;
    public const byte TokenDone = 0xFD;

    // DONE status flags
    public const ushort DoneFinal = 0x0000;
    public const ushort DoneMore = 0x0001;
    public const ushort DoneError = 0x0002;
    public const ushort DoneCount = 0x0010;
    public const ushort DoneAttn = 0x0020;

    // Transaction Manager request types
    public const ushort TmBeginXact = 5;
    public const ushort TmCommitXact = 7;
    public const ushort TmRollbackXact = 8;

    public static byte[] EncodePacket(
        TdsPacketType type,
        TdsPacketStatus status,
        ReadOnlySpan<byte> payload,
        ushort spid = 0,
        byte packetId = 1)
    {
        int totalLength = HeaderLength + payload.Length;
        if (totalLength > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(payload), $"TDS packet length {totalLength} exceeds 65535.");
        }

        byte[] packet = new byte[totalLength];
        packet[0] = (byte)type;
        packet[1] = (byte)status;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)totalLength);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), spid);
        packet[6] = packetId;
        packet[7] = 0x00;
        payload.CopyTo(packet.AsSpan(HeaderLength));
        return packet;
    }

    public static async Task WritePacketAsync(
        Stream stream,
        TdsPacketType type,
        TdsPacketStatus status,
        ReadOnlyMemory<byte> payload,
        ushort spid = 0,
        byte packetId = 1,
        CancellationToken cancellationToken = default)
    {
        byte[] packet = EncodePacket(type, status, payload.Span, spid, packetId);
        await stream.WriteAsync(packet, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    public static async Task WriteMessageAsync(
        Stream stream,
        TdsPacketType type,
        ReadOnlyMemory<byte> payload,
        ushort spid = 0,
        int maxPacketSize = DefaultPacketSize,
        CancellationToken cancellationToken = default)
    {
        int maxPayload = maxPacketSize - HeaderLength;
        if (payload.Length == 0)
        {
            await WritePacketAsync(stream, type, TdsPacketStatus.EndOfMessage, ReadOnlyMemory<byte>.Empty, spid, 1, cancellationToken);
            return;
        }

        int offset = 0;
        byte packetId = 1;
        while (offset < payload.Length)
        {
            int chunkSize = Math.Min(maxPayload, payload.Length - offset);
            bool isLast = offset + chunkSize >= payload.Length;
            TdsPacketStatus status = isLast ? TdsPacketStatus.EndOfMessage : TdsPacketStatus.Normal;
            byte[] packet = EncodePacket(type, status, payload.Span.Slice(offset, chunkSize), spid, packetId);
            await stream.WriteAsync(packet, cancellationToken);
            offset += chunkSize;
            packetId++;
        }

        await stream.FlushAsync(cancellationToken);
    }

    public static async Task<TdsPacket?> ReadPacketAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        byte[] header = new byte[HeaderLength];
        int headerRead = await ReadUpToAsync(stream, header, cancellationToken);
        if (headerRead == 0)
        {
            return null;
        }

        if (headerRead < HeaderLength)
        {
            throw new EndOfStreamException($"Truncated TDS packet header ({headerRead} of {HeaderLength} bytes).");
        }

        var type = (TdsPacketType)header[0];
        var status = (TdsPacketStatus)header[1];
        ushort length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(2, 2));
        if (length < HeaderLength)
        {
            throw new InvalidDataException($"Invalid TDS packet length {length}.");
        }

        ushort spid = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(4, 2));
        byte packetId = header[6];

        int payloadLength = length - HeaderLength;
        byte[] payload = new byte[payloadLength];
        if (payloadLength > 0)
        {
            await ReadExactAsync(stream, payload, cancellationToken);
        }

        byte[] raw = new byte[length];
        Buffer.BlockCopy(header, 0, raw, 0, HeaderLength);
        Buffer.BlockCopy(payload, 0, raw, HeaderLength, payloadLength);

        return new TdsPacket(type, status, spid, packetId, payload, raw);
    }

    public static async Task<TdsMessage?> ReadMessageAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        using var payloadMs = new MemoryStream();
        using var wireMs = new MemoryStream();
        TdsPacketType? messageType = null;
        ushort spid = 0;

        while (true)
        {
            TdsPacket? packet = await ReadPacketAsync(stream, cancellationToken);
            if (packet is null)
            {
                if (messageType is null)
                {
                    return null;
                }

                throw new EndOfStreamException("TDS stream ended before EOM packet.");
            }

            messageType ??= packet.Type;
            spid = packet.Spid;
            payloadMs.Write(packet.Payload, 0, packet.Payload.Length);
            wireMs.Write(packet.RawBytes, 0, packet.RawBytes.Length);

            if ((packet.Status & TdsPacketStatus.EndOfMessage) != 0)
            {
                return new TdsMessage(messageType.Value, spid, payloadMs.ToArray(), wireMs.ToArray());
            }
        }
    }

    public static byte[] BuildPreloginPayload(
        TdsEncryptionOption encryption,
        bool marsEnabled,
        string instanceName = "MSSQLServer",
        Version? version = null)
    {
        Version ver = version ?? new Version(16, 0, 1000, 0);
        byte[] instanceBytes = Encoding.ASCII.GetBytes(instanceName + "\0");
        byte[] versionData =
        [
            (byte)ver.Major,
            (byte)ver.Minor,
            (byte)(ver.Build >> 8),
            (byte)(ver.Build & 0xFF),
            (byte)(ver.Revision >> 8),
            (byte)(ver.Revision & 0xFF)
        ];
        byte[] encData = [(byte)encryption];
        byte[] threadData = [0, 0, 0, 1];
        byte[] marsData = [marsEnabled ? (byte)1 : (byte)0];

        // 5 options * 5 bytes + 1 terminator byte (0xFF) = 26 bytes header
        const int headerBytes = 5 * 5 + 1;
        int off0 = headerBytes;
        int off1 = off0 + versionData.Length;
        int off2 = off1 + encData.Length;
        int off3 = off2 + instanceBytes.Length;
        int off4 = off3 + threadData.Length;
        int total = off4 + marsData.Length;

        byte[] buf = new byte[total];
        int p = 0;
        WriteOption(buf, ref p, 0x00, (ushort)off0, (ushort)versionData.Length); // VERSION
        WriteOption(buf, ref p, 0x01, (ushort)off1, (ushort)encData.Length);     // ENCRYPTION
        WriteOption(buf, ref p, 0x02, (ushort)off2, (ushort)instanceBytes.Length); // INSTOPT
        WriteOption(buf, ref p, 0x03, (ushort)off3, (ushort)threadData.Length);  // THREADID
        WriteOption(buf, ref p, 0x04, (ushort)off4, (ushort)marsData.Length);    // MARS
        buf[p] = 0xFF;

        versionData.CopyTo(buf, off0);
        encData.CopyTo(buf, off1);
        instanceBytes.CopyTo(buf, off2);
        threadData.CopyTo(buf, off3);
        marsData.CopyTo(buf, off4);
        return buf;

        static void WriteOption(byte[] target, ref int pos, byte token, ushort offset, ushort length)
        {
            target[pos++] = token;
            BinaryPrimitives.WriteUInt16BigEndian(target.AsSpan(pos, 2), offset);
            pos += 2;
            BinaryPrimitives.WriteUInt16BigEndian(target.AsSpan(pos, 2), length);
            pos += 2;
        }
    }

    public static TdsPreloginInfo ParsePreloginPayload(ReadOnlySpan<byte> payload)
    {
        var version = new Version(0, 0, 0, 0);
        var encryption = TdsEncryptionOption.EncryptOff;
        string instance = string.Empty;
        bool mars = false;

        int pos = 0;
        while (pos < payload.Length)
        {
            byte token = payload[pos++];
            if (token == 0xFF)
            {
                break;
            }

            ushort offset = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
            pos += 2;
            ushort length = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
            pos += 2;

            ReadOnlySpan<byte> data = payload.Slice(offset, length);
            switch (token)
            {
                case 0x00 when data.Length >= 6:
                    int build = (data[2] << 8) | data[3];
                    int rev = (data[4] << 8) | data[5];
                    version = new Version(data[0], data[1], build, rev);
                    break;
                case 0x01 when data.Length >= 1:
                    encryption = (TdsEncryptionOption)data[0];
                    break;
                case 0x02:
                    instance = Encoding.ASCII.GetString(data).TrimEnd('\0');
                    break;
                case 0x04 when data.Length >= 1:
                    mars = data[0] != 0;
                    break;
            }
        }

        return new TdsPreloginInfo(version, encryption, instance, mars);
    }

    public static byte[] BuildLogin7Payload(
        string serverName,
        string userName,
        string password,
        string database,
        string appName = "SqlTunnel.Sql.Tests",
        bool integratedSecurity = false)
    {
        // TDS 7.4 Login7 fixed header is 94 bytes.
        const int fixedHeaderSize = 94;
        byte[] hostBytes = Encoding.Unicode.GetBytes(Environment.MachineName);
        byte[] userBytes = integratedSecurity ? [] : Encoding.Unicode.GetBytes(userName);
        byte[] passBytes = integratedSecurity ? [] : ObfuscateTdsPassword(password);
        byte[] appBytes = Encoding.Unicode.GetBytes(appName);
        byte[] serverBytes = Encoding.Unicode.GetBytes(serverName);
        byte[] dbBytes = Encoding.Unicode.GetBytes(database);

        int offset = fixedHeaderSize;
        int hostOff = offset;
        offset += hostBytes.Length;
        int userOff = offset;
        offset += userBytes.Length;
        int passOff = offset;
        offset += passBytes.Length;
        int appOff = offset;
        offset += appBytes.Length;
        int serverOff = offset;
        offset += serverBytes.Length;
        int dbOff = offset;
        offset += dbBytes.Length;

        byte[] buf = new byte[offset];
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0, 4), offset);      // Length
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 0x74000004); // TDSVersion 7.4
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(8, 4), DefaultPacketSize);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(12, 4), 0x07000000); // ClientProgVer
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(16, 4), Environment.ProcessId);
        // OptionFlags2 at byte 25: 0x80 = Integrated Security
        buf[25] = integratedSecurity ? (byte)0x80 : (byte)0x00;

        WriteField(buf, 36, hostOff, hostBytes.Length / 2);     // HostName
        WriteField(buf, 40, userOff, userBytes.Length / 2);     // UserName
        WriteField(buf, 44, passOff, passBytes.Length / 2);     // Password
        WriteField(buf, 48, appOff, appBytes.Length / 2);       // AppName
        WriteField(buf, 52, serverOff, serverBytes.Length / 2); // ServerName
        // ibDatabase at 68
        WriteField(buf, 68, dbOff, dbBytes.Length / 2);         // Database

        hostBytes.CopyTo(buf, hostOff);
        userBytes.CopyTo(buf, userOff);
        passBytes.CopyTo(buf, passOff);
        appBytes.CopyTo(buf, appOff);
        serverBytes.CopyTo(buf, serverOff);
        dbBytes.CopyTo(buf, dbOff);
        return buf;

        static void WriteField(byte[] target, int headerOffset, int dataOffset, int charLen)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(target.AsSpan(headerOffset, 2), (ushort)dataOffset);
            BinaryPrimitives.WriteUInt16LittleEndian(target.AsSpan(headerOffset + 2, 2), (ushort)charLen);
        }
    }

    public static TdsLogin7Info ParseLogin7Payload(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 94)
        {
            throw new InvalidDataException($"Login7 payload too short ({payload.Length} bytes).");
        }

        bool integrated = (payload[25] & 0x80) != 0;
        string host = ReadFieldString(payload, 36);
        string user = ReadFieldString(payload, 40);
        string pass = ReadFieldPassword(payload, 44);
        string app = ReadFieldString(payload, 48);
        string server = ReadFieldString(payload, 52);
        string db = ReadFieldString(payload, 68);

        return new TdsLogin7Info(host, user, pass, app, server, db, integrated);

        static string ReadFieldString(ReadOnlySpan<byte> src, int headerOffset)
        {
            ushort off = BinaryPrimitives.ReadUInt16LittleEndian(src.Slice(headerOffset, 2));
            ushort charLen = BinaryPrimitives.ReadUInt16LittleEndian(src.Slice(headerOffset + 2, 2));
            if (charLen == 0)
            {
                return string.Empty;
            }

            return Encoding.Unicode.GetString(src.Slice(off, charLen * 2));
        }

        static string ReadFieldPassword(ReadOnlySpan<byte> src, int headerOffset)
        {
            ushort off = BinaryPrimitives.ReadUInt16LittleEndian(src.Slice(headerOffset, 2));
            ushort charLen = BinaryPrimitives.ReadUInt16LittleEndian(src.Slice(headerOffset + 2, 2));
            if (charLen == 0)
            {
                return string.Empty;
            }

            return DeobfuscateTdsPassword(src.Slice(off, charLen * 2));
        }
    }

    public static byte[] ObfuscateTdsPassword(string password)
    {
        byte[] raw = Encoding.Unicode.GetBytes(password);
        for (int i = 0; i < raw.Length; i++)
        {
            byte b = (byte)(raw[i] ^ 0xA5);
            raw[i] = (byte)(((b & 0x0F) << 4) | ((b & 0xF0) >> 4));
        }

        return raw;
    }

    public static string DeobfuscateTdsPassword(ReadOnlySpan<byte> obfuscated)
    {
        byte[] raw = new byte[obfuscated.Length];
        for (int i = 0; i < obfuscated.Length; i++)
        {
            byte b = obfuscated[i];
            byte swapped = (byte)(((b & 0x0F) << 4) | ((b & 0xF0) >> 4));
            raw[i] = (byte)(swapped ^ 0xA5);
        }

        return Encoding.Unicode.GetString(raw);
    }

    public static byte[] BuildSqlBatchPayload(string sqlText) =>
        Encoding.Unicode.GetBytes(sqlText);

    public static string ParseSqlBatchPayload(ReadOnlySpan<byte> payload)
    {
        // TDS 7.2+ SQLBatch can begin with ALL_HEADERS (first 4 bytes = total header len).
        if (payload.Length >= 4)
        {
            int allHeadersLen = BinaryPrimitives.ReadInt32LittleEndian(payload.Slice(0, 4));
            if (allHeadersLen >= 4 && allHeadersLen <= payload.Length && allHeadersLen % 2 == 0)
            {
                // Check if ALL_HEADERS looks like a standard 22-byte TransactionDescriptor header.
                if (allHeadersLen == 22 && BinaryPrimitives.ReadInt32LittleEndian(payload.Slice(4, 4)) == 18)
                {
                    return Encoding.Unicode.GetString(payload.Slice(allHeadersLen));
                }
            }
        }

        return Encoding.Unicode.GetString(payload);
    }

    public static byte[] BuildTransactionManagerPayload(ushort requestType)
    {
        byte[] buf = new byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(buf, requestType);
        return buf;
    }

    public static byte[] BuildLoginAckResponse(string database, string serverName = "SqlTunnelLab")
    {
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.Unicode, leaveOpen: true);

        // ENVCHANGE (database)
        byte[] dbBytes = Encoding.Unicode.GetBytes(database);
        byte[] oldDbBytes = Encoding.Unicode.GetBytes("master");
        int envLen = 1 + 1 + dbBytes.Length + 1 + oldDbBytes.Length;
        bw.Write(TokenEnvChange);
        bw.Write((ushort)envLen);
        bw.Write((byte)1); // Type: Database
        bw.Write((byte)(dbBytes.Length / 2));
        bw.Write(dbBytes);
        bw.Write((byte)(oldDbBytes.Length / 2));
        bw.Write(oldDbBytes);

        // LOGINACK
        byte[] progName = Encoding.Unicode.GetBytes(serverName);
        int loginAckLen = 1 + 4 + 1 + progName.Length + 4;
        bw.Write(TokenLoginAck);
        bw.Write((ushort)loginAckLen);
        bw.Write((byte)1);                  // Interface: TSQL
        bw.Write((uint)0x04000074);         // TDS 7.4
        bw.Write((byte)(progName.Length / 2));
        bw.Write(progName);
        bw.Write([16, 0, 3, 232]);          // Version 16.0.1000

        // DONE
        WriteDoneToken(bw, DoneFinal, 0);
        bw.Flush();
        return ms.ToArray();
    }

    public static byte[] BuildSingleColumnResultSet(string columnName, IReadOnlyList<string> rows)
    {
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.Unicode, leaveOpen: true);

        // COLMETADATA (1 NVARCHAR column)
        byte[] colBytes = Encoding.Unicode.GetBytes(columnName);
        bw.Write(TokenColMetaData);
        bw.Write((ushort)1);            // Column count
        bw.Write((uint)0);              // UserType
        bw.Write((ushort)0x0001);       // Flags: Nullable
        bw.Write((byte)0xE7);           // Type: NVARCHAR
        bw.Write((ushort)8000);         // Max length
        bw.Write([0x09, 0x04, 0xD0, 0x00, 0x34]); // Collation
        bw.Write((byte)(colBytes.Length / 2));
        bw.Write(colBytes);

        foreach (string row in rows)
        {
            byte[] rowBytes = Encoding.Unicode.GetBytes(row);
            bw.Write(TokenRow);
            bw.Write((ushort)rowBytes.Length);
            bw.Write(rowBytes);
        }

        WriteDoneToken(bw, DoneFinal | DoneCount, (ulong)rows.Count);
        bw.Flush();
        return ms.ToArray();
    }

    public static byte[] BuildErrorResponse(int errorNumber, string message, byte severity = 14)
    {
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.Unicode, leaveOpen: true);

        byte[] msgBytes = Encoding.Unicode.GetBytes(message);
        byte[] serverBytes = Encoding.Unicode.GetBytes("SqlTunnelLab");
        byte[] procBytes = [];

        int len = 4 + 1 + 1 + 2 + msgBytes.Length + 1 + serverBytes.Length + 1 + procBytes.Length + 4;
        bw.Write(TokenError);
        bw.Write((ushort)len);
        bw.Write(errorNumber);
        bw.Write((byte)1);        // State
        bw.Write(severity);       // Class/Severity
        bw.Write((ushort)(msgBytes.Length / 2));
        bw.Write(msgBytes);
        bw.Write((byte)(serverBytes.Length / 2));
        bw.Write(serverBytes);
        bw.Write((byte)0);        // ProcName len
        bw.Write(1);              // LineNumber

        WriteDoneToken(bw, DoneError | DoneFinal, 0);
        bw.Flush();
        return ms.ToArray();
    }

    public static byte[] BuildDoneResponse(ushort status, ulong rowCount = 0)
    {
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.Unicode, leaveOpen: true);
        WriteDoneToken(bw, status, rowCount);
        bw.Flush();
        return ms.ToArray();
    }

    public static (IReadOnlyList<string> Rows, ushort DoneStatus, ulong RowCount, string? ErrorMessage) ParseTabularResult(ReadOnlySpan<byte> payload)
    {
        var rows = new List<string>();
        ushort doneStatus = 0;
        ulong rowCount = 0;
        string? errorMessage = null;

        int pos = 0;
        while (pos < payload.Length)
        {
            byte token = payload[pos++];
            switch (token)
            {
                case TokenColMetaData:
                    {
                        ushort count = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(pos, 2));
                        pos += 2;
                        for (int i = 0; i < count; i++)
                        {
                            pos += 4 + 2 + 1 + 2 + 5; // UserType + Flags + Type + MaxLen + Collation
                            byte colNameLen = payload[pos++];
                            pos += colNameLen * 2;
                        }

                        break;
                    }
                case TokenRow:
                    {
                        ushort byteLen = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(pos, 2));
                        pos += 2;
                        if (byteLen == 0xFFFF)
                        {
                            rows.Add(string.Empty);
                        }
                        else
                        {
                            rows.Add(Encoding.Unicode.GetString(payload.Slice(pos, byteLen)));
                            pos += byteLen;
                        }

                        break;
                    }
                case TokenError:
                    {
                        ushort tokLen = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(pos, 2));
                        pos += 2;
                        int endPos = pos + tokLen;
                        pos += 4 + 1 + 1; // ErrorNumber + State + Class
                        ushort msgChars = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(pos, 2));
                        pos += 2;
                        errorMessage = Encoding.Unicode.GetString(payload.Slice(pos, msgChars * 2));
                        pos = endPos;
                        break;
                    }
                case TokenEnvChange:
                case TokenLoginAck:
                    {
                        ushort tokLen = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(pos, 2));
                        pos += 2 + tokLen;
                        break;
                    }
                case TokenDone:
                    {
                        doneStatus = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(pos, 2));
                        pos += 2;
                        pos += 2; // CurCmd
                        rowCount = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(pos, 8));
                        pos += 8;
                        break;
                    }
                default:
                    throw new InvalidDataException($"Unexpected TDS token 0x{token:X2} at offset {pos - 1}.");
            }
        }

        return (rows, doneStatus, rowCount, errorMessage);
    }

    public static byte[] EncodeSmpFrame(SmpFrame frame)
    {
        uint totalLen = (uint)(SmpHeaderLength + frame.Payload.Length);
        byte[] buf = new byte[totalLen];
        buf[0] = (byte)TdsPacketType.SmpFrame;
        buf[1] = (byte)frame.Flags;
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(2, 2), frame.SessionId);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), totalLen);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(8, 4), frame.SequenceNumber);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(12, 4), frame.Window);
        frame.Payload.CopyTo(buf.AsSpan(SmpHeaderLength));
        return buf;
    }

    public static async Task WriteSmpFrameAsync(Stream stream, SmpFrame frame, CancellationToken cancellationToken = default)
    {
        byte[] bytes = EncodeSmpFrame(frame);
        await stream.WriteAsync(bytes, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    public static async Task<SmpFrame?> ReadSmpFrameAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        byte[] header = new byte[SmpHeaderLength];
        int read = await ReadUpToAsync(stream, header, cancellationToken);
        if (read == 0)
        {
            return null;
        }

        if (read < SmpHeaderLength)
        {
            throw new EndOfStreamException($"Truncated SMP header ({read} of {SmpHeaderLength}).");
        }

        if (header[0] != (byte)TdsPacketType.SmpFrame)
        {
            throw new InvalidDataException($"Expected SMP frame SMID 0x53, got 0x{header[0]:X2}.");
        }

        var flags = (SmpFlags)header[1];
        ushort sid = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(2, 2));
        uint totalLen = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(4, 4));
        if (totalLen < SmpHeaderLength || totalLen > 1024 * 1024)
        {
            throw new InvalidDataException($"Invalid SMP frame length {totalLen}.");
        }

        uint seqNum = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
        uint window = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(12, 4));
        int payloadLen = (int)(totalLen - SmpHeaderLength);
        byte[] payload = new byte[payloadLen];
        if (payloadLen > 0)
        {
            await ReadExactAsync(stream, payload, cancellationToken);
        }

        return new SmpFrame(flags, sid, seqNum, window, payload);
    }

    public static async Task<int> ReadUpToAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int r = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), cancellationToken);
            if (r == 0)
            {
                return offset;
            }

            offset += r;
        }

        return offset;
    }

    public static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int r = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), cancellationToken);
            if (r == 0)
            {
                throw new EndOfStreamException($"Expected {buffer.Length} bytes, got {offset}.");
            }

            offset += r;
        }
    }

    private static void WriteDoneToken(BinaryWriter bw, ushort status, ulong rowCount)
    {
        bw.Write(TokenDone);
        bw.Write(status);
        bw.Write((ushort)0x00C1); // SELECT / generic CurCmd
        bw.Write(rowCount);
    }
}

/// <summary>
/// Wraps TLS handshake records in TDS Prelogin (0x12) packets during handshake, then switches to
/// direct TLS record passthrough after authentication completes (authentic MS-TDS 7.4 TLS behavior).
/// </summary>
internal sealed class TdsPreloginTlsStream : Stream
{
    private readonly Stream _inner;
    private readonly bool _isServer;
    private readonly MemoryStream _readBuffer = new();
    private int _readOffset;
    private bool _handshakeComplete;
    private byte _outboundPacketId = 1;

    public TdsPreloginTlsStream(Stream inner, bool isServer)
    {
        _inner = inner;
        _isServer = isServer;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public void CompleteHandshake() => _handshakeComplete = true;

    public override void Flush() => _inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_handshakeComplete && _readOffset >= _readBuffer.Length)
        {
            return await _inner.ReadAsync(buffer, cancellationToken);
        }

        if (_readOffset < _readBuffer.Length)
        {
            int available = (int)_readBuffer.Length - _readOffset;
            int toCopy = Math.Min(available, buffer.Length);
            _readBuffer.GetBuffer().AsSpan(_readOffset, toCopy).CopyTo(buffer.Span);
            _readOffset += toCopy;
            if (_readOffset >= _readBuffer.Length)
            {
                _readBuffer.SetLength(0);
                _readOffset = 0;
            }

            return toCopy;
        }

        // Read TDS 0x12 packet(s) containing TLS handshake bytes.
        TdsMessage? msg = await TdsProtocol.ReadMessageAsync(_inner, cancellationToken);
        if (msg is null)
        {
            return 0;
        }

        if (msg.Type != TdsPacketType.Prelogin)
        {
            throw new InvalidDataException($"Expected TDS Prelogin (0x12) during TLS handshake, got 0x{(byte)msg.Type:X2}.");
        }

        int copyNow = Math.Min(msg.Payload.Length, buffer.Length);
        msg.Payload.AsSpan(0, copyNow).CopyTo(buffer.Span);
        if (copyNow < msg.Payload.Length)
        {
            _readBuffer.Write(msg.Payload, copyNow, msg.Payload.Length - copyNow);
        }

        return copyNow;
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_handshakeComplete)
        {
            await _inner.WriteAsync(buffer, cancellationToken);
            return;
        }

        // Wrap TLS handshake record(s) in TDS 0x12 Prelogin packet(s).
        TdsPacketType packetType = _isServer ? TdsPacketType.Prelogin : TdsPacketType.Prelogin;
        int offset = 0;
        while (offset < buffer.Length)
        {
            int chunk = Math.Min(TdsProtocol.MaxPayloadPerPacket, buffer.Length - offset);
            bool isLast = offset + chunk >= buffer.Length;
            TdsPacketStatus status = isLast ? TdsPacketStatus.EndOfMessage : TdsPacketStatus.Normal;
            byte[] packet = TdsProtocol.EncodePacket(packetType, status, buffer.Span.Slice(offset, chunk), 0, _outboundPacketId++);
            await _inner.WriteAsync(packet, cancellationToken);
            offset += chunk;
        }

        await _inner.FlushAsync(cancellationToken);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
