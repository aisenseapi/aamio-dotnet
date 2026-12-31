"""Build, test and pack aamio for .NET with nothing but the .NET SDK.

    python tools/build.py           # builds and runs the shared vectors and the client against a fake service
    python tools/build.py --live    # then one thread end to end against aamio.at, gate, presence, the board's read side
    python tools/build.py --pack    # after the tests, packs a clean committed tree only

The SDK is found through AAMIO_DOTNET (the dotnet binary), DOTNET_ROOT, or
PATH. Any SDK from 8 on builds the library; the tests run on .NET 10.
"""

import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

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


def release_commit():
    """A published package must describe exactly the source it was built from."""
    command = ["git", "-c", "safe.directory=" + ROOT.replace("\\", "/"), "-C", ROOT]
    status = subprocess.run(command + ["status", "--porcelain", "--untracked-files=normal"], capture_output=True, text=True)
    if status.returncode != 0:
        sys.exit("cannot pack: the repository state could not be checked")
    if status.stdout.strip():
        sys.exit("cannot pack: commit and review the working-tree changes first")
    revision = subprocess.run(command + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True)
    return revision.stdout.strip()


def pack():
    commit = release_commit()
    run("pack", os.path.join("src", "Aamio"), "-c", "Release", "-o", "build", "-tl:off", "-nologo", "-p:RepositoryCommit=" + commit)
    project = ET.parse(os.path.join(ROOT, "src", "Aamio", "Aamio.csproj"))
    version = project.findtext(".//Version")
    with zipfile.ZipFile(os.path.join(ROOT, "build", "Aamio." + version + ".nupkg")) as package:
        nuspec = ET.fromstring(package.read("Aamio.nuspec"))
        repository = next((item for item in nuspec.iter() if item.tag.split("}")[-1] == "repository"), None)
        recorded = repository.get("commit") if repository is not None else None
    if recorded != commit:
        sys.exit("cannot release: the package does not name the source commit")
    print("Package source commit: " + recorded, flush=True)


def main():
    tests = os.path.join("tests", "Aamio.Tests")
    run("build", tests, "-c", "Release", "-tl:off", "-nologo")
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "vectors", os.path.join("testdata", "vectors.json"))
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "reader", os.path.join("testdata", "vectors.json"))
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "readlimits")
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "domainkeys", os.path.join("testdata", "domain_keys_vectors.json"))
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "sign", os.path.join("testdata", "sign_vectors.json"))
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "localstatus", os.path.join("testdata", "local_status_vectors.json"))
    run("run", "--no-build", "-c", "Release", "--project", tests, "--", "guide", os.path.join("testdata", "guide_vectors.json"))
    if "--live" in sys.argv:
        run("run", "--no-build", "-c", "Release", "--project", tests, "--", "live")
    if "--pack" in sys.argv:
        pack()
    else:
        print("Tests complete. No package built. Use --pack from a reviewed, clean commit.")


if __name__ == "__main__":
    main()
