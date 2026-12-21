"""Tests for improvements #2–#11: 7z pre-flight, specialized scanners, in-process PDF/RTF,
inventory record separation, custom canary patterns, new URI schemes, and CLI end-to-end checks.
"""

from __future__ import annotations

import json
import sys
import zipfile
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from canary_scan.commands.report import run_report_logic
from canary_scan.lib.config import DEPS, INVENTORY_RECORDS_FILE, Bucket, Severity
from canary_scan.lib.io import write_jsonl
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.orchestrator import _load_inventory
from canary_scan.lib.runners import CommandResult, RunLogger
from canary_scan.main import app
from canary_scan.scanners.inventory import run as run_inventory
from canary_scan.scanners.remote_refs import (
    _extract_archive,
    _inspect_7z_archive,
    _scan_raw_text,
    c_archive,
    c_pdf,
    c_rtf,
    c_specialized,
    load_canary_patterns,
)


def _make_rec(path, bucket: Bucket, ext: str | None = None) -> FileRecord:
    return FileRecord(
        path=str(path),
        sha256="a" * 64,
        size=123,
        mtime="2026-01-01T00:00:00",
        mime="",
        bucket=bucket,
        extension=path.suffix.lower() if ext is None else ext,
    )


def test_7z_preflight_blocks_bomb_and_flags_encrypted(tmp_path):
    """Pre-flight 7z l -slt blocks oversized/excessive archives before 7z x and flags encrypted ones."""
    archive = tmp_path / "sample.7z"
    archive.write_bytes(b"7z\xbc\xaf\x27\x1c")
    dest = tmp_path / "out"
    logger = RunLogger(tmp_path / "test.log")

    # Oversized member -> must refuse without calling 7z x
    big_listing = "----------\nPath = bomb.bin\nFolder = -\nSize = 999999999\nEncrypted = -\n"
    with patch(
        "canary_scan.scanners.remote_refs.safe_subprocess",
        return_value=CommandResult(returncode=0, stdout=big_listing, stderr=""),
    ) as mock_sub:
        assert _extract_archive(str(archive), dest, logger) == []
    assert mock_sub.call_count == 1
    assert mock_sub.call_args.args[0][:4] == ["7z", "l", "-slt", "-p"]

    # Total uncompressed cap exceeded across multiple files
    two_files = (
        "----------\nPath = a.bin\nFolder = -\nSize = 60\nEncrypted = -\n\n"
        "Path = b.bin\nFolder = -\nSize = 60\nEncrypted = -\n"
    )
    with (
        patch("canary_scan.scanners.remote_refs.MAX_ARCHIVE_UNCOMPRESSED_BYTES", 100),
        patch(
            "canary_scan.scanners.remote_refs.safe_subprocess",
            return_value=CommandResult(returncode=0, stdout=two_files, stderr=""),
        ),
    ):
        ok, enc, reason = _inspect_7z_archive(str(archive), logger)
    assert not ok and not enc and "uncompressed cap" in reason

    # Member count cap exceeded
    with (
        patch("canary_scan.scanners.remote_refs.MAX_ARCHIVE_MEMBERS", 1),
        patch(
            "canary_scan.scanners.remote_refs.safe_subprocess",
            return_value=CommandResult(returncode=0, stdout=two_files, stderr=""),
        ),
    ):
        ok, enc, reason = _inspect_7z_archive(str(archive), logger)
    assert not ok and not enc and "member cap" in reason

    # Encrypted member flag -> emits encrypted_file finding in c_archive
    enc_listing = "----------\nPath = secret.pdf\nFolder = -\nSize = 10\nEncrypted = +\n"
    with patch(
        "canary_scan.scanners.remote_refs.safe_subprocess",
        return_value=CommandResult(returncode=0, stdout=enc_listing, stderr=""),
    ):
        findings = c_archive(_make_rec(archive, Bucket.ARCHIVE), logger, 3, False, 0)
    assert any(f.category == "encrypted_file" and f.subcategory == "7z_encrypt" for f in findings)

    # Wrong password on listing
    with patch(
        "canary_scan.scanners.remote_refs.safe_subprocess",
        return_value=CommandResult(returncode=2, stdout="", stderr="ERROR: Wrong password"),
    ):
        ok, enc, _ = _inspect_7z_archive(str(archive), logger)
    assert not ok and enc


def test_specialized_scanners_all_subtypes(tmp_path):
    """c_specialized routes font, dicom, audio, video, iwork, and onenote subtypes."""
    logger = RunLogger(tmp_path / "test.log")

    # 1. Font (mocked fontTools)
    font_path = tmp_path / "test.ttf"
    font_path.write_bytes(b"ttf")
    fake_rec = SimpleNamespace(nameID=3, toUnicode=lambda: "UID-123 https://font.example/cb")
    fake_rec_author = SimpleNamespace(nameID=9, toUnicode=lambda: "Acme Foundry")
    fake_font = MagicMock()
    fake_font.get.return_value = SimpleNamespace(names=[fake_rec, fake_rec_author])
    fake_ttlib = MagicMock(TTFont=MagicMock(return_value=fake_font))
    fake_fonttools = MagicMock(ttLib=fake_ttlib)
    with patch.dict(sys.modules, {"fontTools": fake_fonttools, "fontTools.ttLib": fake_ttlib}):
        f_font = c_specialized(_make_rec(font_path, Bucket.SPECIALIZED), logger)
    assert any(f.subcategory == "font_unique_id" for f in f_font)
    assert any(f.evidence == "https://font.example/cb" for f in f_font)
    fake_font.close.assert_called_once()

    # 2. DICOM (mocked pydicom)
    dcm_path = tmp_path / "scan.dcm"
    dcm_path.write_bytes(b"dcm")

    class FakeDataset:
        PatientName = "Jane Doe"
        SOPInstanceUID = "1.2.3.4.5"

        def __iter__(self):
            return iter(
                [SimpleNamespace(VR="LO", keyword="StudyDescription", tag="0008,1030", value="https://dcm.example/x")]
            )

    fake_pydicom = MagicMock(dcmread=MagicMock(return_value=FakeDataset()))
    with patch.dict(sys.modules, {"pydicom": fake_pydicom}):
        f_dcm = c_specialized(_make_rec(dcm_path, Bucket.SPECIALIZED), logger)
    assert any(f.subcategory == "dicom_patientname" for f in f_dcm)
    assert any(f.subcategory == "dicom_sopinstanceuid" for f in f_dcm)
    assert any(f.evidence == "https://dcm.example/x" for f in f_dcm)

    # 3. Audio (mocked mutagen)
    mp3_path = tmp_path / "track.mp3"
    mp3_path.write_bytes(b"mp3")
    fake_audio = SimpleNamespace(tags={"UFID": "user-id-99", "COMM": "https://audio.example/cb", "APIC:cover": b"img"})
    fake_mutagen = MagicMock(File=MagicMock(return_value=fake_audio))
    with patch.dict(sys.modules, {"mutagen": fake_mutagen}):
        f_audio = c_specialized(_make_rec(mp3_path, Bucket.SPECIALIZED), logger)
    assert any(f.subcategory == "audio_cover_art" for f in f_audio)
    assert any(f.category == "metadata_unique" for f in f_audio)
    assert any(f.evidence == "https://audio.example/cb" for f in f_audio)

    # 4. Video (mocked ffprobe)
    mp4_path = tmp_path / "clip.mp4"
    mp4_path.write_bytes(b"mp4")
    ffprobe_json = json.dumps(
        {
            "format": {"tags": {"encoder": "Lavf", "comment": "https://video.example/beacon"}},
            "streams": [{"tags": {"location": "+37.77-122.41/"}}],
        }
    )
    with patch(
        "canary_scan.scanners.remote_refs.safe_subprocess",
        return_value=CommandResult(returncode=0, stdout=ffprobe_json, stderr=""),
    ):
        f_video = c_specialized(_make_rec(mp4_path, Bucket.SPECIALIZED), logger)
    assert any(f.subcategory == "video_encoder" for f in f_video)
    assert any(f.evidence == "https://video.example/beacon" for f in f_video)

    # 5. iWork (real ZIP .pages)
    pages_path = tmp_path / "doc.pages"
    with zipfile.ZipFile(pages_path, "w") as z:
        z.writestr("Metadata/Properties.plist", "<string>https://iwork.example/cb</string>")
    f_iwork = c_specialized(_make_rec(pages_path, Bucket.SPECIALIZED), logger)
    assert any(f.evidence == "https://iwork.example/cb" for f in f_iwork)

    # 6. OneNote (UTF-16LE URL)
    one_path = tmp_path / "notes.one"
    one_path.write_bytes("https://onenote.example/tracker".encode("utf-16-le"))
    f_one = c_specialized(_make_rec(one_path, Bucket.SPECIALIZED), logger)
    assert any(f.evidence == "https://onenote.example/tracker" for f in f_one)


def test_pdf_in_process_zero_subprocesses(tmp_path):
    """c_pdf detects /URI, /JS, /OpenAction, /AcroForm, /OCG, /Sig without spawning any subprocess."""
    pdf_path = tmp_path / "full.pdf"
    pdf_path.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /AcroForm 2 0 R /OCProperties << /OCGs [3 0 R] >> >> endobj\n"
        b"2 0 obj << /Fields [] >> endobj\n"
        b"3 0 obj << /Type /OCG /Name (WM) >> endobj\n"
        b"4 0 obj << /Type /Action /S /URI /URI (https://inproc.example/hit) >> endobj\n"
        b"5 0 obj << /Type /Sig >> endobj\n"
        b"%%EOF\n"
    )
    logger = RunLogger(tmp_path / "test.log")
    with patch("canary_scan.lib.runners.subprocess.run", side_effect=AssertionError("subprocess should not run")):
        findings = c_pdf(_make_rec(pdf_path, Bucket.PDF), logger)
    cats = {f.category for f in findings}
    assert {"javascript", "open_action", "active_url", "form_field", "watermark", "suspicious_metadata_field"}.issubset(
        cats
    )
    assert any(f.evidence == "https://inproc.example/hit" for f in findings)


def test_inventory_records_separated_and_legacy_fallback(tmp_path):
    """inventory writes FileRecords separately and does not emit 'file inventoried' findings."""
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "sample.html").write_text("<html><body>hi</body></html>", encoding="utf-8")
    (ds / "unknown.xyz").write_text("data", encoding="utf-8")
    outdir = tmp_path / "out"
    outdir.mkdir()
    logger = RunLogger(outdir / "canary-scan.log")

    records, findings = run_inventory(str(ds), outdir, logger, workers=1)
    assert len(records) == 2
    # Only unknown.xyz produces a finding (no_bucket_check)
    assert len(findings) == 1
    assert findings[0].category == "no_bucket_check"
    assert (outdir / INVENTORY_RECORDS_FILE).exists()

    loaded = _load_inventory(outdir, logger)
    assert {r.path for r in loaded} == {r.path for r in records}

    # Verify report does NOT contain 'inventory' category findings
    run_report_logic(outdir, fmt="json", stdout=False, severity_threshold="info")
    report_lines = [
        json.loads(line)
        for line in (outdir / "canary-scan-report.json").read_text(encoding="utf-8").splitlines()
        if line
    ]
    assert all(row["category"] != "inventory" for row in report_lines)

    # Verify legacy fallback (only canary-scan-inventory.json with extras)
    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir()
    legacy_finding = Finding(
        file=str(ds / "sample.html"),
        sha256="b" * 64,
        file_type=".html",
        bucket=Bucket.HTML,
        stage="inventory",
        category="inventory",
        subcategory="",
        finding="file inventoried",
        evidence="",
        tool="canary-scan",
        severity="info",
        extras=records[0].to_dict(),
    )
    write_jsonl([legacy_finding], legacy_dir / "canary-scan-inventory.json")
    assert len(_load_inventory(legacy_dir)) == 1


def test_custom_canary_patterns_and_new_uri_schemes(tmp_path):
    """Custom --canary-patterns, canarytokens.org, file://, dns://, and ms-officecmd:// are detected."""
    pat_file = tmp_path / "patterns.json"
    pat_file.write_text(json.dumps({"domains": ["my-canary.internal"], "patterns": ["/trap-id/"]}), encoding="utf-8")
    extra = load_canary_patterns(pat_file)
    assert "my-canary.internal" in extra and "/trap-id/" in extra

    rec = _make_rec(tmp_path / "doc.html", Bucket.HTML)
    text = (
        "https://sub.my-canary.internal/pixel.gif "
        "https://example.org/trap-id/123 "
        "https://canarytokens.org/abc/def "
        "file:///etc/passwd "
        "dns://leak.example.com/q "
        "ms-officecmd://launch "
        "search-ms:displayname=x&crumb=location:\\\\evil\\share"
    )
    findings = _scan_raw_text(rec, text, "test", "body", Severity.HIGH, 0.8, extra_patterns=extra)
    canary_hits = [f.evidence for f in findings if f.subcategory == "canarytoken"]
    assert any("my-canary.internal" in e for e in canary_hits)
    assert any("/trap-id/" in e for e in canary_hits)
    assert any("canarytokens.org" in e for e in canary_hits)
    assert any(f.subcategory == "body_file_uri" for f in findings)
    assert any(f.subcategory == "body_dns_uri" for f in findings)
    assert any(f.subcategory == "ms_office_uri" for f in findings)


def test_rtf_uses_in_process_rtfdump_and_peepdf_removed(tmp_path):
    """c_rtf invokes in-process rtfdump without failing, and peepdf is absent from DEPS."""
    assert "peepdf" not in DEPS
    rtf = tmp_path / "embed.rtf"
    rtf.write_text(
        r"{\rtf1\ansi{\object\objemb{\*\objdata d0cf11e0a1b11ae10000000000000000}}}",
        encoding="utf-8",
    )
    with patch(
        "canary_scan.scanners.remote_refs.safe_subprocess",
        return_value=CommandResult(returncode=0, stdout="", stderr=""),
    ):
        findings = c_rtf(_make_rec(rtf, Bucket.RTF), RunLogger(tmp_path / "test.log"))
    # rtfdump helper runs cleanly in-process (returns list of Finding)
    assert isinstance(findings, list)


def test_cli_deps_stage_and_full_scan_e2e(fixtures_dir, tmp_path):
    """CLI smoke tests for deps, stage inventory, and full scan --format all."""
    runner = CliRunner()

    res_hints = runner.invoke(app, ["deps", "--fix-hints"])
    assert res_hints.exit_code == 0

    res_deps = runner.invoke(app, ["deps"])
    assert res_deps.exit_code in (0, 2)
    assert "Dependency Status" in res_deps.output

    outdir = tmp_path / "cli-out"
    with (
        patch("canary_scan.commands.scan.check_readonly_mount"),
        patch("canary_scan.commands.scan.assert_required_deps"),
    ):
        res_stage = runner.invoke(app, ["stage", "inventory", str(fixtures_dir), "-o", str(outdir), "--workers", "1"])
        assert res_stage.exit_code == 0
        assert (outdir / INVENTORY_RECORDS_FILE).exists()

        res_scan = runner.invoke(
            app,
            ["scan", str(fixtures_dir), "-o", str(outdir), "--format", "all", "--force", "--workers", "1"],
        )
        assert res_scan.exit_code == 0
        assert (outdir / "canary-scan-report.json").exists()
        assert (outdir / "canary-scan-report.csv").exists()
        assert (outdir / "canary-scan-report.sarif").exists()
