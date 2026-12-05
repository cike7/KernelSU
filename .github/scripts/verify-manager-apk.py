"""Check the final CI artifact against the kernel's manager identity and ABI."""

import os
import re
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from repack_apk import find_android_tool


def main() -> None:
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_file():
        sys.exit("Expected exactly one final Manager APK")
    apk = sys.argv[1]
    apksigner = find_android_tool("apksigner")
    aapt = find_android_tool("aapt")
    if apksigner is None or aapt is None:
        sys.exit("Android build-tools (apksigner and aapt) are required")

    signature = subprocess.check_output(
        [str(apksigner), "verify", "--verbose", "--print-certs", apk], text=True
    )
    print(signature)
    digests = re.findall(
        r"^(?:Signer #\d+|V2 Signer):? certificate SHA-256 digest: ([0-9a-fA-F]+)",
        signature,
        re.MULTILINE,
    )
    if [digest.lower() for digest in digests] != [os.environ["EXPECTED_HASH"].lower()]:
        sys.exit("Final APK signing certificate does not match the kernel")
    if "Verified using v2 scheme (APK Signature Scheme v2): true" not in signature:
        sys.exit("Final APK must have an APK Signature Scheme v2 signature")

    badging = subprocess.check_output([str(aapt), "dump", "badging", apk], text=True)
    package = re.search(r"^package: name='([^']+)'", badging, re.MULTILINE)
    if package is None or package[1] != os.environ["KSU_PACKAGE_NAME"]:
        sys.exit("Final APK package name does not match the kernel")

    with ZipFile(apk) as archive:
        names = set(archive.namelist())
    arches = {name.split("/")[1] for name in names if name.startswith("lib/")}
    required = {f"lib/arm64-v8a/{name}" for name in ("libksud.so", "libkernelsu.so", "libadbroot.so")}
    if arches != {"arm64-v8a"} or not required.issubset(names):
        sys.exit("Final APK must contain only ARM64 libraries, including ksud and Manager JNI")
    print(f"Verified final APK: package={package[1]}, ABI=arm64-v8a, ksud and JNI present")


if __name__ == "__main__":
    main()
