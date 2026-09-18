"""Build, test and pack aamio for .NET with nothing but the .NET SDK.

    python tools/build.py           # builds, runs the shared vectors and the client against a fake service, packs build/Aamio.<version>.nupkg
    python tools/build.py --live    # then one thread end to end against aamio.at, gate, presence, the board's read side

The SDK is found through AAMIO_DOTNET (the dotnet binary), DOTNET_ROOT, or
PATH. Any SDK from 8 on builds the library; the tests run on .NET 10.
"""

import os
import shutil
import subprocess
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def find_dotnet():
    explicit = os.environ.get("AAMIO_DOTNET")
    if explicit:
        return explicit
    root = os.environ.get("DOTNET_ROOT")
    if root:
        candidate = os.path.join(root, "dotnet.exe" if os.name == "nt" else "dotnet")
        if os.path.exists(candidate):
            return candidate
    found = shutil.which("dotnet")
    if found:
        return found
    sys.exit("no dotnet: set AAMIO_DOTNET or DOTNET_ROOT, or put dotnet on PATH")


DOTNET = find_dotnet()


def run(*args):
    print("$ dotnet " + " ".join(args), flush=True)
    result = subprocess.run([DOTNET, *args], cwd=ROOT)
    if result.returncode != 0:
        sys.exit(result.returncode)


def main():
    tests = os.path.join("tests", "Aamio.Tests")
    run("build", tests, "-c", "Release", "-tl:off", "-nologo")
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "vectors", os.path.join("testdata", "vectors.json"))
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "reader", os.path.join("testdata", "vectors.json"))
    run("pack", os.path.join("src", "Aamio"), "-c", "Release", "-o", "build", "-tl:off", "-nologo")
    if "--live" in sys.argv:
        run("run", "--no-build", "-c", "Release", "--project", tests, "--", "live")


if __name__ == "__main__":
    main()
