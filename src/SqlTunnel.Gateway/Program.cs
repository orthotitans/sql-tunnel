namespace SqlTunnel.Gateway;

using SqlTunnel.Core.Errors;

public static class Program
{
    public static int Main(string[] args)
    {
        _ = args;
        return (int)CliExitCode.Success;
    }
}
