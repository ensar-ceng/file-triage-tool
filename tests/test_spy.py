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
