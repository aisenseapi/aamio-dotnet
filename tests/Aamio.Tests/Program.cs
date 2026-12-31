using System;
using System.Threading.Tasks;

namespace Aamio.Tests;

/// <summary>
/// The test runner, with no framework in between:
///
///   dotnet run --project tests/Aamio.Tests -- vectors [testdata/vectors.json]
///   dotnet run --project tests/Aamio.Tests -- reader [testdata/vectors.json]
///   dotnet run --project tests/Aamio.Tests -- readlimits
///   dotnet run --project tests/Aamio.Tests -- domainkeys [testdata/domain_keys_vectors.json]
///   dotnet run --project tests/Aamio.Tests -- sign [testdata/sign_vectors.json]
///   dotnet run --project tests/Aamio.Tests -- localstatus [testdata/local_status_vectors.json]
///   dotnet run --project tests/Aamio.Tests -- guide [testdata/guide_vectors.json]
///   dotnet run --project tests/Aamio.Tests -- guide-answers VECTORS BASE OUT
///   dotnet run --project tests/Aamio.Tests -- guide-one VECTORS NAME HOME
///   dotnet run --project tests/Aamio.Tests -- guide-real HOME [--all]
///   dotnet run --project tests/Aamio.Tests -- --local-status HOME
///   dotnet run --project tests/Aamio.Tests -- live
///   dotnet run --project tests/Aamio.Tests -- interop &lt; request.json
/// </summary>
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        string suite = args.Length > 0 ? args[0] : "vectors";
        switch (suite)
        {
            case "vectors":
                return await Vectors.Run(args.Length > 1 ? args[1] : "testdata/vectors.json");
            case "reader":
                return await Reader.Run(args.Length > 1 ? args[1] : "testdata/vectors.json");
            case "readlimits":
                return await ReadLimits.Run();
            case "domainkeys":
                return DomainKeysVectors.Run(args.Length > 1 ? args[1] : "testdata/domain_keys_vectors.json");
            case "sign":
                return SignVectors.Run(args.Length > 1 ? args[1] : "testdata/sign_vectors.json");
            case "localstatus":
                return LocalStatusVectors.Run(args.Length > 1 ? args[1] : "testdata/local_status_vectors.json");
            case "--local-status" when args.Length == 2:
                Console.WriteLine(LocalStatus.Read(args[1]).GetRawText());
                return 0;
            case "guide":
                return await GuideVectors.Run(args.Length > 1 ? args[1] : "testdata/guide_vectors.json");
            case "guide-answers" when args.Length == 4:
                return await GuideVectors.Answers(args[1], args[2], args[3]);
            case "guide-one" when args.Length == 4:
                return await GuideVectors.One(args[1], args[2], args[3]);
            case "guide-real" when args.Length == 2 || args.Length == 3 && args[2] == "--all":
                return await GuideVectors.Real(args[1], args.Length == 3);
            case "live":
                return await Live.Run();
            case "interop":
                return Interop.Run();
            default:
                Console.Error.WriteLine("vectors, reader, readlimits, domainkeys, sign, localstatus, guide, guide-answers VECTORS BASE OUT, guide-one VECTORS NAME HOME, guide-real HOME [--all], --local-status HOME, live or interop");
                return 2;
        }
    }
}

/// <summary>The checks' bookkeeping: ok or FAIL per line, the tally at the end, and the exit code.</summary>
internal static class Check
{
    private static int _passed;
    private static int _failed;

    internal static void Section(string name) => Console.WriteLine(name);

    internal static void Ok(bool condition, string label)
    {
        if (condition)
        {
            _passed++;
        }
        else
        {
            _failed++;
        }
        Console.WriteLine((condition ? "  ok    " : "  FAIL  ") + label);
    }

    internal static int Done()
    {
        Console.WriteLine();
        Console.WriteLine(_passed + " passed, " + _failed + " failed");
        return _failed == 0 ? 0 : 1;
    }
}
