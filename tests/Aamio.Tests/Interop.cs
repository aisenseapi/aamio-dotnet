using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Aamio.Tests;

/// <summary>
/// The .NET side of tests/interop.py: reads one JSON object on stdin, opens
/// what Python sealed, verifies what Python signed, seals and signs for
/// Python, and prints one JSON object. Nothing touches the network.
/// </summary>
internal static class Interop
{
    internal static int Run()
    {
        using var stdin = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
        var input = Json.Object(stdin.ReadToEnd()) ?? throw new InvalidDataException("one JSON object on stdin");
        Keys keys = Keys.FromSeedHex((string)input["dotnet_seed"]!);
        string py = (string)input["py_public"]!;
        string signingInput = (string)input["signing_input"]!;
        var output = new Dictionary<string, object?>
        {
            ["dotnet_public"] = keys.PublicKey,
            ["opened"] = Codec.Utf8(keys.Open(py, (string)input["envelope_from_py"]!)),
            ["py_signature_verifies"] = Keys.Verify(py, (string)input["py_signature"]!, signingInput),
            ["envelope_from_dotnet"] = keys.Seal(py, (string)input["plaintext_for_py"]!),
            ["dotnet_signature"] = keys.Sign(signingInput),
        };
        using var stdout = Console.OpenStandardOutput();
        byte[] bytes = Codec.Utf8(Json.Write(output) + "\n");
        stdout.Write(bytes, 0, bytes.Length);
        return 0;
    }
}
