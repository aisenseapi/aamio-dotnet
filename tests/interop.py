""".NET and Python as one client: what one seals the other opens, what one signs the other verifies.

Run from aamio-dotnet after `python tools/build.py`, with the aamio-python
checkout beside it and dotnet on PATH, or AAMIO_DOTNET pointing at the dotnet
binary:

    python tests/interop.py

Nothing touches the network. Python is the reference because its box is
PyNaCl's, which the shared vectors were made with; .NET is the port under test.
"""

import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
PYTHON = os.path.join(ROOT, "..", "aamio-python")
sys.path[:0] = [os.path.join(PYTHON, "src"), os.path.join(PYTHON, "addons", "sign", "src")]

from nacl.signing import SigningKey, VerifyKey  # noqa: E402
from aamio.crypto import Keys, b64url, thread_signing_input, unb64url  # noqa: E402
from aamio_sign import signatures  # noqa: E402

DOTNET = os.environ.get("AAMIO_DOTNET") or "dotnet"
PROJECT = os.path.join(ROOT, "tests", "Aamio.Tests")


def main():
    py = Keys(os.urandom(32))
    dotnet_seed = os.urandom(32)
    dotnet_public = b64url(bytes(SigningKey(dotnet_seed).verify_key))
    signing_input = thread_signing_input("ohcibx4t22xc6hx22fch", '{"hello":"from python"}')
    text = "Signert på en maskin, sjekket på en annen 🐍\n"
    record = {"kind": "file", "name": "nyhetsbrev på ø.txt", "size": len(text.encode("utf-8")), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
    publisher = signatures.generate_key()
    request = {
        "dotnet_seed": dotnet_seed.hex(),
        "py_public": py.public,
        "signing_input": signing_input,
        "py_signature": py.sign(signing_input),
        "plaintext_for_py": "fra .NET, åpnet i python #",
        "envelope_from_py": py.seal(dotnet_public, "fra python, åpnet i .NET 🐍".encode("utf-8")),
        "file_name": record["name"],
        "file_text": text,
        "py_file_signature": signatures.sign(publisher, record),
        "py_key_list": signatures.key_file(publisher.verify_key).decode("ascii"),
    }
    run = subprocess.run([DOTNET, "run", "--no-build", "-c", "Release", "--project", PROJECT, "--", "interop"], cwd=ROOT, input=json.dumps(request).encode("utf-8"), capture_output=True, check=True)
    out = json.loads(run.stdout.decode("utf-8"))

    checks = [
        (out["dotnet_public"] == dotnet_public, ".NET derives the same public key from the seed as PyNaCl"),
        (out["opened"] == "fra python, åpnet i .NET 🐍", ".NET opens what Python sealed to it"),
        (out["py_signature_verifies"] is True, ".NET verifies Python's signature"),
        (py.open(dotnet_public, out["envelope_from_dotnet"]).decode("utf-8") == request["plaintext_for_py"], "Python opens what .NET sealed to it"),
    ]
    try:
        VerifyKey(unb64url(dotnet_public)).verify(signing_input.encode("utf-8"), unb64url(out["dotnet_signature"]))
        checks.append((True, "Python verifies .NET's signature"))
    except Exception:
        checks.append((False, "Python verifies .NET's signature"))

    checks += [
        (out["py_file_signature_says"] == "verified", ".NET verifies a file that Python signed as a publisher"),
        (out["py_file_signature_says_of_a_renamed_file"] == "name_differs", ".NET tells a renamed file from a changed one"),
        (out["dotnet_key_list"].encode("ascii") == signatures.key_file(SigningKey(dotnet_seed).verify_key), ".NET writes the key list Python writes"),
    ]
    try:
        kid = signatures.verify(out["dotnet_file_signature"], record, signatures.load_jwks(out["dotnet_key_list"].encode("ascii")))
        checks.append((kid == signatures.thumbprint(SigningKey(dotnet_seed).verify_key), "Python verifies a file that .NET signed as a publisher"))
    except ValueError as error:
        checks.append((False, "Python verifies a file that .NET signed as a publisher: %s" % error))

    failed = 0
    for ok, label in checks:
        print(("  ok    " if ok else "  FAIL  ") + label)
        failed += 0 if ok else 1
    print("\n%d passed, %d failed" % (len(checks) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
