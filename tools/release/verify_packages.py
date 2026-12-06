#!/usr/bin/env python3
"""Verify the exact APK, AAB, and checksum ledger staged for distribution."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
from xml.etree import ElementTree
from zipfile import ZipFile

PACKAGE = "com.androgrid.worker"
OFFICIAL_SIGNER = "754d59244fd968c6db88e45d0f100bf5356543b4d8d13160c057ae9a0a86c381"
BUNDLETOOL_SHA256 = "a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29"
ANDROID = "{http://schemas.android.com/apk/res/android}"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def read_tool(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode != 0:
        lines = "\n".join(result.stdout.splitlines()[:12])
        raise SystemExit(f"{Path(args[0]).name} failed ({result.returncode}):\n{lines}")
    return result.stdout


def sdk_tool(directory, name, windows_suffix):
    suffix = windows_suffix if (directory / (name + windows_suffix)).is_file() else ""
    return str(directory / (name + suffix))


def verify_abi(path, prefix, required_entry):
    with ZipFile(path) as archive:
        names = archive.namelist()
    require(len(set(names)) == len(names) and required_entry in names,
            f"{path.name} has duplicate entries or lacks {required_entry}")
    abis = {name.removeprefix(prefix).partition("/")[0]
            for name in names if name.startswith(prefix) and name.endswith(".so")}
    require(abis == {"arm64-v8a"}, f"{path.name} must contain only ARM64 native libraries")


def verify_apk(apk, tools, version, code):
    apksigner = sdk_tool(tools, "apksigner", ".bat")
    aapt2 = sdk_tool(tools, "aapt2", ".exe")
    certs = read_tool(apksigner, "verify", "-Werr", "--verbose", "--print-certs", "--print-certs-pem", str(apk))
    require(re.findall(r"^Number of signers: (\d+)$", certs, re.M) == ["1"],
            "APK must have exactly one signer")
    require(re.search(r"^Verified using v2 scheme .*: true$", certs, re.M), "APK v2 signature is required")
    # Build Tools versions label their signer summaries differently. The verified certificate bytes are stable.
    pem = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", certs, re.S)
    require(len(pem) == 1, "APK verification must yield exactly one public certificate")
    signer = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[0])).hexdigest()
    require(signer == OFFICIAL_SIGNER,
            f"APK signer SHA-256 {signer} does not match the official signing certificate")

    badging = read_tool(aapt2, "dump", "badging", str(apk))
    packages = re.findall(r"^package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'.*$", badging, re.M)
    require(packages == [(PACKAGE, code, version)], f"Unexpected APK package or version: {packages}")
    minimum_sdk = re.findall(r"^sdkVersion:'([^']+)'$", badging, re.M)
    target_sdk = re.findall(r"^targetSdkVersion:'([^']+)'$", badging, re.M)
    require(minimum_sdk == ["28"] and target_sdk == ["34"],
            f"Unexpected APK SDK levels: minimum={minimum_sdk}, target={target_sdk}; expected 28 and 34")
    require("application-debuggable" not in badging.splitlines(), "APK must not be debuggable")
    verify_abi(apk, "lib/", "classes.dex")
    return pem[0]


def verify_bundle(bundle, bundletool, version, code, public_cert):
    require(sha256(bundletool) == BUNDLETOOL_SHA256, "Bundletool checksum does not match the pinned version")
    certs = read_tool("keytool", "-printcert", "-jarfile", str(bundle))
    require(re.findall(r"^Signer #(\d+):$", certs, re.M) == ["1"],
            "AAB must have exactly one signer")
    fingerprints = re.findall(r"^\s*SHA256:\s*([0-9A-F:]+)$", certs, re.M)
    require([digest.replace(":", "").lower() for digest in fingerprints] == [OFFICIAL_SIGNER],
            "AAB signer does not match the official signing certificate")
    # Use only the pinned public certificate as trust for strict JAR entry verification.
    with tempfile.TemporaryDirectory() as directory:
        cert = Path(directory) / "public-signing-cert.pem"
        trust = Path(directory) / "public-signing-trust.p12"
        cert.write_text(public_cert, encoding="ascii")
        read_tool("keytool", "-importcert", "-noprompt", "-alias", "official",
                  "-file", str(cert), "-keystore", str(trust), "-storepass", "changeit")
        read_tool("jarsigner", "-verify", "-strict", "-keystore", str(trust),
                  "-storepass", "changeit", str(bundle), "official")

    xml = read_tool("java", "-jar", str(bundletool), "dump", "manifest", f"--bundle={bundle}")
    manifest = ElementTree.fromstring(xml)
    application = manifest.find("application")
    sdk = manifest.find("uses-sdk")
    require(manifest.tag == "manifest" and manifest.get("package") == PACKAGE
            and manifest.get(ANDROID + "versionCode") == code
            and manifest.get(ANDROID + "versionName") == version,
            "Unexpected AAB package or version")
    require(application is not None and application.get(ANDROID + "debuggable", "false") == "false",
            "AAB base application must not be debuggable")
    require(sdk is not None and sdk.get(ANDROID + "minSdkVersion") == "28"
            and sdk.get(ANDROID + "targetSdkVersion") == "34",
            "AAB SDK levels do not match the release policy")
    verify_abi(bundle, "base/lib/", "base/dex/classes.dex")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("tag")
    parser.add_argument("version_code")
    parser.add_argument("build_tools", type=Path)
    parser.add_argument("bundletool", type=Path)
    args = parser.parse_args()
    require(re.fullmatch(r"v\d+\.\d+\.\d+(?:-[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?", args.tag)
            and re.fullmatch(r"[1-9][0-9]*", args.version_code),
            "Expected a version tag and a positive Android version code")
    version = args.tag.removeprefix("v")

    hashes = {}
    for extension in ("apk", "aab"):
        aliases = [f"androgrid-worker{suffix}.{extension}" for suffix in ("", "-release", f"-{args.tag}")]
        require(all((args.dist / name).is_file() for name in aliases), f"Missing {extension.upper()} release assets")
        for name in aliases:
            hashes[name] = sha256(args.dist / name)
        require(len({hashes[name] for name in aliases}) == 1, f"{extension.upper()} aliases differ")
    require({path.name for pattern in ("*.apk", "*.aab") for path in args.dist.glob(pattern)} == set(hashes),
            "Unexpected package in distribution directory")
    ledger = (args.dist / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
    require(sorted(ledger) == sorted(f"{digest}  {name}" for name, digest in hashes.items()),
            "Checksum ledger does not match every staged APK and AAB")
    apk = (args.dist / "androgrid-worker.apk").resolve()
    require(0 < apk.stat().st_size <= 25 * 1024 * 1024, "APK is empty or exceeds the 25 MiB limit")
    cert = verify_apk(apk, args.build_tools.resolve(), version, args.version_code)
    verify_bundle((args.dist / "androgrid-worker.aab").resolve(), args.bundletool.resolve(),
                  version, args.version_code, cert)
    print(json.dumps({"package": PACKAGE, "version": version, "version_code": int(args.version_code),
                      "signer_sha256": OFFICIAL_SIGNER, "sha256": hashes}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
