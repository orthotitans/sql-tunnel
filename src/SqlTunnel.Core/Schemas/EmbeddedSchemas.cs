namespace SqlTunnel.Core.Schemas;

using System.Reflection;

public static class EmbeddedSchemas
{
    public const string ClientSchemaResourceName = "SqlTunnel.Core.Schemas.client.schema.json";
    public const string GatewaySchemaResourceName = "SqlTunnel.Core.Schemas.gateway.schema.json";

    public static string ReadClientSchemaJson() => ReadResource(ClientSchemaResourceName);

    public static string ReadGatewaySchemaJson() => ReadResource(GatewaySchemaResourceName);

    private static string ReadResource(string resourceName)
    {
        Assembly assembly = typeof(EmbeddedSchemas).Assembly;
        using Stream stream = assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Embedded schema resource '{resourceName}' was not found.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
