import json
import os

import spy


def test_entropy_bounds():
    assert spy.calculate_entropy(b"") == 0.0
    assert spy.calculate_entropy(b"AAAA") == 0.0
    assert round(spy.calculate_entropy(bytes(range(256))), 4) == 8.0


def test_classify_entropy():
    assert spy.classify_entropy(1) == "Low"
    assert spy.classify_entropy(6) == "Medium"
    assert spy.classify_entropy(7.9) == "High"


def test_detect_file_type():
    assert spy.detect_file_type(b"MZ\x90\x00") == "PE/EXE"
    assert spy.detect_file_type(b"PK\x03\x04rest") == "ZIP/OOXML"
    assert spy.detect_file_type(b"hello") == "Unknown"


def test_docx_is_not_a_mismatch():
    assert spy.check_extension_mismatch(".docx", "ZIP/OOXML") == (False, "ZIP/OOXML")


def test_exe_disguised_as_pdf_is_flagged():
    assert spy.check_extension_mismatch(".pdf", "PE/EXE") == (True, "PDF")


def test_exe_with_unknown_extension_is_flagged():
    assert spy.check_extension_mismatch(".txt", "PE/EXE") == (True, None)


def test_find_indicators_separates_urls_and_ips():
    strings = ["powershell -EncodedCommand AAA", "http://evil.example/a.ps1", "callback 10.0.0.5", "999.1.1.1"]
    suspicious, urls, ips = spy.find_indicators(strings)
    keywords = {s["keyword"] for s in suspicious}
    assert {"powershell", "-encodedcommand"} <= keywords
    assert urls == ["http://evil.example/a.ps1"]
    assert ips == ["10.0.0.5"]


def test_main_on_sample_file(tmp_path):
    sample = os.path.join(os.path.dirname(__file__), "..", "sample.bin")
    out = tmp_path / "report.json"
    report = spy.main([sample, "-o", str(out)])
    assert json.loads(out.read_text()) == report
    assert report["file_name"] == "sample.bin"
    assert len(report["hashes"]["sha256"]) == 64
    assert any(s["keyword"] == "cmd.exe" for s in report["suspicious_strings"])
    assert "http://example.com" in report["urls"]


# --- PE analysis ---------------------------------------------------------

from pathlib import Path
from types import SimpleNamespace

import pytest

NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")


def fake_section(name, entropy, characteristics, raw=4096, virtual=4096):
    return SimpleNamespace(
        Name=name.encode().ljust(8, b"\x00"),
        Characteristics=characteristics,
        SizeOfRawData=raw,
        Misc_VirtualSize=virtual,
        get_entropy=lambda: entropy,
    )


def test_normal_code_section_is_clean():
    info = spy.inspect_section(fake_section(".text", 6.2, spy.SCN_MEM_EXECUTE))
    assert info["name"] == ".text"
    assert info["executable"] and not info["writable"]
    assert info["suspicious_reasons"] == []


def test_packed_section_is_flagged():
    flags = spy.SCN_MEM_EXECUTE | spy.SCN_MEM_WRITE
    info = spy.inspect_section(fake_section("UPX0", 7.8, flags, raw=0, virtual=65536))
    reasons = " ".join(info["suspicious_reasons"])
    assert "high entropy" in reasons
    assert "writable and executable" in reasons
    assert "empty on disk" in reasons
    assert "packer" in reasons


def test_high_entropy_resources_are_expected():
    assert spy.inspect_section(fake_section(".rsrc", 7.5, 0))["suspicious_reasons"] == []


def test_malformed_pe_returns_error(tmp_path):
    fake = tmp_path / "broken.exe"
    fake.write_bytes(b"MZ" + b"\x00" * 100)
    report = spy.analyze_file(fake)
    assert report["file_type"] == "PE/EXE"
    assert "error" in report["pe"]


@pytest.mark.skipif(not NOTEPAD.exists(), reason="Windows only")
def test_notepad_looks_clean():
    pe = spy.analyze_pe(NOTEPAD)
    assert pe["entry_section"] == ".text"
    assert pe["warnings"] == []
