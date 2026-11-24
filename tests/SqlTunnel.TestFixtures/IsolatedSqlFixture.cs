namespace SqlTunnel.TestFixtures;

using System.Net;
using System.Net.Sockets;
using Microsoft.Data.SqlClient;

public sealed class IsolatedSqlFixture : IAsyncDisposable
{
    public const string LocalDbServer = @"(localdb)\MSSQLLocalDB";

    private readonly List<TcpListener> _listeners = [];

    public static string BuildLocalDbConnectionString(string database = "master")
    {
        var builder = new SqlConnectionStringBuilder
        {
            DataSource = LocalDbServer,
            InitialCatalog = database,
            IntegratedSecurity = true,
            Encrypt = true,
            TrustServerCertificate = false,
            ConnectTimeout = 5
        };
        string cs = builder.ConnectionString;
        if (!cs.Contains("TrustServerCertificate", StringComparison.OrdinalIgnoreCase))
        {
            cs += ";TrustServerCertificate=False";
        }

        return cs;
    }

    public static async Task<bool> IsLocalDbAvailableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await using var conn = new SqlConnection(BuildLocalDbConnectionString());
            await conn.OpenAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (SqlException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    public IPEndPoint StartLoopbackEchoServer(CancellationToken cancellationToken = default)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _listeners.Add(listener);

        _ = Task.Run(async () =>
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    using TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
                    await using NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[32 * 1024];
                    while (true)
                    {
                        int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                        if (read == 0)
                        {
                            break;
                        }

                        await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }
            }
        }, cancellationToken);

        return (IPEndPoint)listener.LocalEndpoint;
    }

    public ValueTask DisposeAsync()
    {
        foreach (TcpListener listener in _listeners)
        {
            try
            {
                listener.Stop();
            }
            catch (SocketException)
            {
            }
        }

        _listeners.Clear();
        return ValueTask.CompletedTask;
    }
}
