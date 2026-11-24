namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Contracts;

public interface IAuditSink
{
    bool IsHealthy { get; }

    Task WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken);

    Task<byte[]> ExportArchiveAsync(long maxBytes, CancellationToken cancellationToken);
}
