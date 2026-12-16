"""Static file triage: hashes, magic-byte type, entropy and suspicious strings.

The analysed file is only read, never executed.
"""

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

# Strings that often appear in droppers, loaders and malicious scripts.
SUSPICIOUS_KEYWORDS = [
    "powershell",
    "-encodedcommand",
    "cmd.exe",
    "rundll32",
    "regsvr32",
    "mshta",
    "certutil",
    "bitsadmin",
    "schtasks",
    "CreateProcess",
    "CreateRemoteThread",
    "VirtualAlloc",
    "WriteProcessMemory",
    "WinExec",
    "ShellExecute",
    "URLDownloadToFile",
    "InternetOpen",
    "IsDebuggerPresent",
    "\\CurrentVersion\\Run",
]

FILE_SIGNATURES = [
    (b"Rar!\x1A\x07", "RAR"),
    (b"\xD0\xCF\x11\xE0", "OLE/Legacy Office"),
    (b"PK\x03\x04", "ZIP/OOXML"),
    (b"\x89PNG", "PNG"),
    (b"%PDF", "PDF"),
    (b"\x7FELF", "ELF"),
    (b"\xFF\xD8\xFF", "JPEG"),
    (b"\x1F\x8B", "GZIP"),
    (b"MZ", "PE/EXE"),
    (b"%!", "PostScript"),
]

EXTENSION_TYPES = {
    ".exe": "PE/EXE",
    ".dll": "PE/EXE",
    ".scr": "PE/EXE",
    ".sys": "PE/EXE",
    ".pdf": "PDF",
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".zip": "ZIP/OOXML",
    ".docx": "ZIP/OOXML",
    ".xlsx": "ZIP/OOXML",
    ".pptx": "ZIP/OOXML",
    ".jar": "ZIP/OOXML",
    ".apk": "ZIP/OOXML",
    ".doc": "OLE/Legacy Office",
    ".xls": "OLE/Legacy Office",
    ".ppt": "OLE/Legacy Office",
    ".msi": "OLE/Legacy Office",
    ".gz": "GZIP",
    ".rar": "RAR",
    ".ps": "PostScript",
}

URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def calculate_entropy(data):
    if not data:
        return 0.0
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in Counter(data).values())


def classify_entropy(entropy):
    if entropy < 5:
        return "Low"
    if entropy < 7:
        return "Medium"
    return "High"  # packed, compressed or encrypted content


def calculate_hashes(data):
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def detect_file_type(data):
    for signature, file_type in FILE_SIGNATURES:
        if data.startswith(signature):
            return file_type
    return "Unknown"


def check_extension_mismatch(extension, detected_type):
    """Return (mismatch, expected_type)."""
    expected = EXTENSION_TYPES.get(extension)
    if expected is None:
        # Unknown extension, but executable content is always worth flagging.
        return detected_type == "PE/EXE", None
    return expected != detected_type, expected


def extract_strings(data, min_length=4):
    return [s.decode("ascii") for s in re.findall(rb"[ -~]{%d,}" % min_length, data)]


def find_indicators(strings):
    suspicious, urls, ips = [], set(), set()
    for text in strings:
        lowered = text.lower()
        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword.lower() in lowered:
                suspicious.append({"text": text, "keyword": keyword})
        urls.update(URL_PATTERN.findall(text))
        ips.update(ip for ip in IP_PATTERN.findall(text) if all(int(p) <= 255 for p in ip.split(".")))
    return suspicious, sorted(urls), sorted(ips)


def analyze_file(path):
    path = Path(path)
    data = path.read_bytes()
    detected_type = detect_file_type(data)
    extension = path.suffix.lower()
    mismatch, expected_type = check_extension_mismatch(extension, detected_type)
    entropy = calculate_entropy(data)
    suspicious, urls, ips = find_indicators(extract_strings(data))

    return {
        "file_name": path.name,
        "size_bytes": len(data),
        "hashes": calculate_hashes(data),
        "file_type": detected_type,
        "extension": extension,
        "extension_mismatch": mismatch,
        "expected_type": expected_type,
        "entropy": round(entropy, 4),
        "entropy_classification": classify_entropy(entropy),
        "suspicious_strings": suspicious,
        "urls": urls,
        "ip_addresses": ips,
    }


def print_summary(report):
    print(f"File      : {report['file_name']} ({report['size_bytes']} bytes)")
    print(f"SHA-256   : {report['hashes']['sha256']}")
    print(f"Type      : {report['file_type']}")
    if report["extension_mismatch"]:
        print(f"[!] Extension mismatch: '{report['extension']}' but content is {report['file_type']}")
    print(f"Entropy   : {report['entropy']} ({report['entropy_classification']})")
    print(f"Suspicious strings: {len(report['suspicious_strings'])}, "
          f"URLs: {len(report['urls'])}, IPs: {len(report['ip_addresses'])}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Static file triage (the file is never executed)")
    parser.add_argument("file", help="File to analyse")
    parser.add_argument("-o", "--output", default="triage_report.json", help="JSON report path")
    args = parser.parse_args(argv)

    if not Path(args.file).is_file():
        sys.exit(f"[x] File not found: {args.file}")

    report = analyze_file(args.file)
    print_summary(report)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)
    print(f"\nReport saved to {args.output}")
    return report


if __name__ == "__main__":
    main()
