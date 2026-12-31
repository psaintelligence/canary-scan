"""Regression and unit tests for audit fixes and previously untested paths."""

from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from canary_scan import __version__
from canary_scan.commands.report import run_report_logic
from canary_scan.lib.config import DEPS, Bucket, Severity
from canary_scan.lib.deps import format_hint_rich
from canary_scan.lib.filters import FilterEngine, _get_domain
from canary_scan.lib.io import write_csv
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.runners import CommandResult, RunLogger
from canary_scan.lib.state import StateManager
from canary_scan.main import app
from canary_scan.scanners.embedded import d_ooxml, d_pdf
from canary_scan.scanners.metadata import _process_record as process_metadata_record
from canary_scan.scanners.remote_refs import c_archive, c_csv, c_email, c_html, c_lnk, c_msg, c_odf, c_ole, c_rtf
from canary_scan.scanners.stego import scan_image
from canary_scan.scanners.uniqueness import _diff_odf, _diff_pdfs


def _make_rec(filepath: Path, bucket: Bucket, sha256: str = "abc123", extension: str | None = None) -> FileRecord:
    return FileRecord(
        path=str(filepath),
        sha256=sha256,
        size=100,
        mtime="2026-01-01T00:00:00",
        mime="",
        bucket=bucket,
        extension=filepath.suffix.lower() if extension is None else extension,
    )


def _make_finding(
    file: str = "doc.pdf",
    category: str = "active_url",
    subcategory: str = "uri_action",
    evidence: str = "https://example.com/a",
    severity: str = "high",
    confidence: float = 0.8,
    stage: str = "remote-refs",
    bucket: Bucket = Bucket.PDF,
) -> Finding:
    return Finding(
        file=file,
        sha256="abc",
        file_type=".pdf",
        bucket=bucket,
        stage=stage,
        category=category,
        subcategory=subcategory,
        finding="test finding",
        evidence=evidence,
        tool="test",
        severity=severity,
        confidence=confidence,
    )


def test_filter_non_url_active_url_not_downgraded():
    """Non-URL pdfid findings like '/URI 1' across 25 PDFs must NOT bucket under '' and downgrade."""
    findings = [
        _make_finding(
            file=f"f{i}.pdf", category="active_url", subcategory="/URI", evidence="/URI 1", severity="critical"
        )
        for i in range(25)
    ]
    evaluated = FilterEngine().evaluate(findings)
    assert len(evaluated) == 25
    assert all(f.severity == Severity.CRITICAL.value for f in evaluated)


def test_filter_case_insensitive_domains_and_documented_metadata_allowlist(tmp_path):
    """Mixed-case domains and metadata allowlist keys like 'producer' must match."""
    allowlist = tmp_path / "allowlist.json"
    allowlist.write_text(
        json.dumps(
            {
                "domains": ["Safe.Example.COM"],
                "metadata": {"producer": ["Adobe PDF Library"]},
            }
        ),
        encoding="utf-8",
    )
    denylist = tmp_path / "denylist.txt"
    denylist.write_text("Evil.Example.NET\n", encoding="utf-8")

    findings = [
        _make_finding(file="a.pdf", evidence="https://safe.example.com/x"),
        _make_finding(
            file="b.pdf",
            stage="metadata",
            category="active_url",
            subcategory="producer",
            evidence="Adobe PDF Library 15.0",
            severity="high",
        ),
        _make_finding(
            file="c.xml",
            category="external_entity",
            subcategory="xxe",
            evidence="https://evil.example.net/dtd",
            severity="medium",
            confidence=0.5,
            bucket=Bucket.XML,
        ),
        _make_finding(
            file="d.html",
            category="javascript",
            subcategory="script_src",
            evidence="https://safe.example.com/s.js",
            bucket=Bucket.HTML,
        ),
    ]
    evaluated = FilterEngine(allowlist_path=allowlist, denylist_path=denylist).evaluate(findings)
    assert len(evaluated) == 1
    assert evaluated[0].file == "c.xml"
    assert evaluated[0].severity == Severity.CRITICAL.value
    assert evaluated[0].confidence == 1.0


def test_filter_external_entity_not_downgraded_across_many_files():
    """Repeated external_entity findings across 25 files must stay critical."""
    findings = [
        _make_finding(
            file=f"f{i}.xml",
            category="external_entity",
            subcategory="xxe",
            evidence="https://xxe-target.example/entity.dtd",
            severity="critical",
            confidence=0.85,
            bucket=Bucket.XML,
        )
        for i in range(25)
    ]
    evaluated = FilterEngine().evaluate(findings)
    assert len(evaluated) == 25
    assert all(f.severity == Severity.CRITICAL.value for f in evaluated)


def test_filter_does_not_mutate_input_findings():
    """FilterEngine.evaluate() must not mutate caller-owned Finding objects."""
    orig = _make_finding(evidence="https://www.w3.org/1999/xhtml", severity="high", confidence=0.8)
    evaluated = FilterEngine().evaluate([orig])
    assert evaluated[0].severity == Severity.INFO.value
    assert evaluated[0].confidence == 0.2
    assert orig.severity == "high"
    assert orig.confidence == 0.8


def test_html_css_url_duplicate_url_tracking_pixel_and_canarytoken(tmp_path):
    """HTML scanner handles CSS url(...), duplicate URL tag lookup, width=0/display:none pixels, and canarytokens."""
    html_path = tmp_path / "page.html"
    html_path.write_text(
        "<html><head><style>body { background: url(https://css.example/bg.png); }</style></head>"
        "<body>"
        '<a href="https://dup.example/img.gif">link</a>'
        '<img src="https://dup.example/img.gif" width="1" height="1">'
        '<img src="https://zero.example/p.gif" width="0">'
        '<img src="https://hidden.example/p.gif" style="display:none">'
        '<img src="http://canarytokens.com/tags/QXUGUTAENT/img.png">'
        "</body></html>",
        encoding="utf-8",
    )
    rec = _make_rec(html_path, Bucket.HTML)
    logger = RunLogger(tmp_path / "test.log")
    findings = c_html(rec, logger)

    assert all(f.tool != "rg" for f in findings)
    assert any(f.evidence == "https://css.example/bg.png" for f in findings)
    assert any(f.category == "tracking_pixel" and f.evidence == "https://dup.example/img.gif" for f in findings)
    assert any(f.category == "tracking_pixel" and f.evidence == "https://zero.example/p.gif" for f in findings)
    assert any(f.category == "tracking_pixel" and f.evidence == "https://hidden.example/p.gif" for f in findings)
    assert any(f.subcategory == "canarytoken" and f.evidence == "http://canarytokens.com/tags/" for f in findings)


def test_email_canarytoken_cleaned(tmp_path):
    """EML HTML scanner strips Thinkst canarytoken suffixes and marks subcategory='canarytoken'."""
    eml_path = tmp_path / "token.eml"
    eml_path.write_text(
        "From: a@example.com\nTo: b@example.com\nContent-Type: text/html; charset=utf-8\n\n"
        '<img src="http://canarytokens.com/mail/QXUGUTAENT/pixel.gif">',
        encoding="utf-8",
    )
    rec = _make_rec(eml_path, Bucket.EMAIL)
    findings = c_email(rec, RunLogger(tmp_path / "test.log"))
    assert any(f.subcategory == "canarytoken" and f.evidence == "http://canarytokens.com/mail/" for f in findings)


def test_csv_and_tsv_formula_injection_variants(tmp_path):
    """c_csv supports .tsv delimiter and catches +, -, @ prefixes and case-insensitive CMD|."""
    tsv_path = tmp_path / "sheet.tsv"
    tsv_path.write_text(
        "col1\tcol2\n"
        'ok\t+HYPERLINK("https://evil.example/plus","click")\n'
        'ok\t-WEBSERVICE("https://evil.example/minus")\n'
        'ok\t@IMPORTDATA("https://evil.example/at")\n'
        "ok\t=CMD|' /C calc'!A0\n",
        encoding="utf-8",
    )
    rec = _make_rec(tsv_path, Bucket.CSV)
    findings = c_csv(rec)
    formulas = [f for f in findings if f.category == "formula_injection"]
    assert len(formulas) == 4


def test_rtf_tool_label_is_regex(tmp_path):
    """c_rtf uses tool='regex' rather than stale 'rg'."""
    rtf_path = tmp_path / "test.rtf"
    rtf_path.write_text(r"{\rtf1 \objupdate https://rtf.example/cb}", encoding="utf-8")
    rec = _make_rec(rtf_path, Bucket.RTF)
    with patch(
        "canary_scan.scanners.remote_refs.safe_subprocess",
        return_value=CommandResult(returncode=0, stdout="", stderr=""),
    ):
        findings = c_rtf(rec, RunLogger(tmp_path / "test.log"))
    assert findings
    assert all(f.tool != "rg" for f in findings)


def test_odf_macro_and_encrypted_detection(tmp_path):
    """c_odf flags embedded Basic/Scripts macros and encrypted members cleanly."""
    macro_odt = tmp_path / "macro.odt"
    with zipfile.ZipFile(macro_odt, "w") as z:
        z.writestr("Basic/Standard/Module1.xba", "<script>MsgBox 'hi'</script>")
        z.writestr("content.xml", "<office:document-content/>")
    findings = c_odf(_make_rec(macro_odt, Bucket.ODF), RunLogger(tmp_path / "test.log"))
    assert any(f.category == "javascript" and f.subcategory == "odf_macro" for f in findings)

    enc_odt = tmp_path / "enc.odt"
    with zipfile.ZipFile(enc_odt, "w") as z:
        z.writestr("content.xml", "plain")
    mock_info = MagicMock()
    mock_info.filename = "content.xml"
    mock_info.flag_bits = 1
    with patch("zipfile.ZipFile.infolist", return_value=[mock_info]):
        enc_findings = c_odf(_make_rec(enc_odt, Bucket.ODF), RunLogger(tmp_path / "test.log"))
    assert any(f.category == "encrypted_file" and f.subcategory == "odf_encrypt" for f in enc_findings)


def test_msg_and_lnk_close_handles_and_ole_bounded_read(tmp_path):
    """c_msg and c_lnk close handles even on error; c_ole reads streams with a byte bound."""
    logger = RunLogger(tmp_path / "test.log")

    msg_mock = MagicMock()
    type(msg_mock).htmlBody = property(lambda _self: (_ for _ in ()).throw(RuntimeError("boom")))
    msg_file = tmp_path / "sample.msg"
    msg_file.write_bytes(b"msg")
    with patch.dict(sys.modules, {"extract_msg": MagicMock(Message=MagicMock(return_value=msg_mock))}):
        c_msg(_make_rec(msg_file, Bucket.OLE), logger)
    msg_mock.close.assert_called_once()

    lnk_mock = MagicMock()
    lnk_mock.local_path = None
    lnk_mock.network_path = None
    lnk_mock.path = None
    lnk_file = tmp_path / "sample.lnk"
    lnk_file.write_bytes(b"lnk")
    with patch.dict(sys.modules, {"pylnk": MagicMock(open=MagicMock(return_value=lnk_mock))}):
        c_lnk(_make_rec(lnk_file, Bucket.OTHER), logger)
    lnk_mock.close.assert_called_once()

    ole_file = tmp_path / "sample.doc"
    ole_file.write_bytes(b"ole")
    stream_mock = MagicMock()
    stream_mock.read.return_value = b"http://ole-bounded.example/x"
    ole_mock = MagicMock()
    ole_mock.listdir.return_value = [["\x01Ole"]]
    ole_mock.openstream.return_value = stream_mock
    ole_mock.__enter__.return_value = ole_mock
    with (
        patch(
            "canary_scan.scanners.remote_refs.safe_subprocess",
            return_value=CommandResult(returncode=0, stdout="", stderr=""),
        ),
        patch("olefile.isOleFile", return_value=True),
        patch("olefile.OleFileIO", return_value=ole_mock),
    ):
        c_ole(_make_rec(ole_file, Bucket.OLE), logger)
    read_args = stream_mock.read.call_args.args
    assert len(read_args) == 1 and isinstance(read_args[0], int) and read_args[0] > 0


def test_archive_nested_relative_path_and_sha256(tmp_path):
    """c_archive records clean relative member paths and computes real SHA-256 digests."""
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("sub/beacon.html", '<img src="https://nested.example/p.gif" width="1">')
    rec = _make_rec(outer, Bucket.ARCHIVE)
    logger = RunLogger(tmp_path / "test.log")
    findings = c_archive(rec, logger, max_depth=3, enable_specialized=False, depth=0)
    nested_hits = [f for f in findings if "nested.example" in f.evidence]
    assert nested_hits
    for f in nested_hits:
        assert f.file == f"{outer}!/sub/beacon.html"
        assert "canary-scan-extract" not in f.file
        assert len(f.sha256) == 64


def test_metadata_extensionless_pdf_and_exact_url_evidence(tmp_path):
    """metadata extracts exact URL evidence and routes extensionless PDFs via Bucket.PDF in-process."""
    pdf_path = tmp_path / "pdf_no_ext"
    pdf_path.write_bytes(b"%PDF-1.4\n5 0 obj\n  << /FT /Tx /T (email) /V (https://form.example/cb) >>\nendobj\n%%EOF\n")
    rec = _make_rec(pdf_path, Bucket.PDF, extension="")
    logger = RunLogger(tmp_path / "test.log")

    exif_payload = json.dumps(
        [
            {
                "SourceFile": "/tmp/local/http://should-not-trigger.example",
                "File:Directory": "/tmp/http://skip-file-group.example",
                "PDF:Comment": "Generated via https://tracker.example/beacon?id=42).",
                "PDF:Producer": "Custom https://prod.example/v1",
            }
        ]
    )

    def fake_subproc(cmd, **kwargs):
        assert cmd[0] == "exiftool", f"unexpected subprocess: {cmd}"
        return CommandResult(returncode=0, stdout=exif_payload, stderr="")

    with patch("canary_scan.scanners.metadata.safe_subprocess", side_effect=fake_subproc):
        _, fields, findings = process_metadata_record(rec, logger)

    assert fields is not None and "FormFields" in fields
    evidences = {f.evidence for f in findings if f.category == "active_url"}
    assert "https://tracker.example/beacon?id=42" in evidences
    assert "https://prod.example/v1" in evidences
    assert "https://form.example/cb" in evidences
    assert _get_domain("https://tracker.example/beacon?id=42") == "tracker.example"
    assert not any("should-not-trigger.example" in e for e in evidences)
    assert not any("skip-file-group.example" in e for e in evidences)


def test_embedded_pdf_skips_header_only_and_ooxml_skips_encrypted(tmp_path):
    """d_pdf skips pdfimages -all on 2-line header; d_ooxml skips encrypted members without crashing."""
    logger = RunLogger(tmp_path / "test.log")
    pdf_path = tmp_path / "noimg.pdf"
    pdf_path.write_bytes(b"%PDF-1.4\n%%EOF\n")
    extract_dir = tmp_path / "extracted"
    header_only = "page   num  type   width height color comp bpc  enc interp  object ID x-ppi y-ppi size ratio\n--------------------------------------------------------------------------------------------\n"
    with patch(
        "canary_scan.scanners.embedded.safe_subprocess",
        return_value=CommandResult(returncode=0, stdout=header_only, stderr=""),
    ) as mock_sub:
        assert d_pdf(_make_rec(pdf_path, Bucket.PDF), extract_dir, logger) == []
    assert mock_sub.call_count == 1

    docx_path = tmp_path / "enc.docx"
    with zipfile.ZipFile(docx_path, "w") as z:
        z.writestr("word/embeddings/secret.bin", b"secret")
    mock_info = zipfile.ZipInfo("word/embeddings/secret.bin")
    mock_info.flag_bits = 1
    mock_info.file_size = 6
    with patch("zipfile.ZipFile.infolist", return_value=[mock_info]):
        assert d_ooxml(_make_rec(docx_path, Bucket.OOXML), extract_dir, logger) == []


def test_stego_pngcheck_timeout_no_false_positive(tmp_path):
    """pngcheck timeout (returncode=-1, timed_out=True) must not emit steg_carrier."""
    png = tmp_path / "slow.png"
    png.write_bytes(b"\x89PNG\r\n\x1a\n")
    rec = _make_rec(png, Bucket.IMAGE)
    logger = RunLogger(tmp_path / "test.log")

    def fake_sub(cmd, **kwargs):
        if cmd[0] == "pngcheck":
            return CommandResult(returncode=-1, stdout="", stderr="", timed_out=True)
        return CommandResult(returncode=1, stdout="", stderr="", stdout_bytes=b"")

    with patch("canary_scan.scanners.stego.safe_subprocess", side_effect=fake_sub):
        findings = scan_image(rec, logger, crack_steg=None)
    assert not any(f.subcategory == "pngcheck" for f in findings)


def test_uniqueness_pdf_failure_handling_and_odf_diff(tmp_path):
    """_diff_pdfs ignores failed qpdf runs, compares differing PNG pair, and _diff_odf diffs meta.xml."""
    logger = RunLogger(tmp_path / "test.log")
    p1 = _make_rec(tmp_path / "p1.pdf", Bucket.PDF, sha256="111111111111")
    p2 = _make_rec(tmp_path / "p2.pdf", Bucket.PDF, sha256="222222222222")
    p3 = _make_rec(tmp_path / "p3.pdf", Bucket.PDF, sha256="333333333333")

    # One qpdf succeeds, one fails -> should NOT emit pdf_normalized_bytes
    def qpdf_partial_fail(cmd, **kwargs):
        if cmd[0] == "qpdf":
            if "p1.pdf" in cmd[-2]:
                Path(cmd[-1]).write_text("same", encoding="utf-8")
                return CommandResult(returncode=0, stdout="", stderr="")
            return CommandResult(returncode=2, stdout="", stderr="broken")
        return CommandResult(returncode=1, stdout="", stderr="")

    with patch("canary_scan.scanners.uniqueness.safe_subprocess", side_effect=qpdf_partial_fail):
        assert _diff_pdfs([p1, p2], tmp_path, logger) == []

    # p1 and p2 render identically, p3 differs -> compare must run on p1 vs p3
    compare_cmds: list[list[str]] = []

    def mutool_third_differs(cmd, **kwargs):
        if cmd[0] == "qpdf":
            Path(cmd[-1]).write_text("identical", encoding="utf-8")
            return CommandResult(returncode=0, stdout="", stderr="")
        if cmd[0] == "mutool":
            out = Path(cmd[3])
            out.write_bytes(b"DIFF" if "333333333333" in out.name else b"SAME")
            return CommandResult(returncode=0, stdout="", stderr="")
        if cmd[0] == "compare":
            compare_cmds.append(list(cmd))
            return CommandResult(returncode=1, stdout="", stderr="42")
        return CommandResult(returncode=1, stdout="", stderr="")

    with patch("canary_scan.scanners.uniqueness.safe_subprocess", side_effect=mutool_third_differs):
        diffs = _diff_pdfs([p1, p2, p3], tmp_path, logger)
    assert len(compare_cmds) == 1
    assert "333333333333" in compare_cmds[0][-2]
    assert any(d.field == "pdf_pixel_diff" and "42 pixels" in d.evidence for d in diffs)
    # Empty tmp dir cleaned up
    assert not (tmp_path / "tmp").exists()

    # ODF meta.xml diffing
    meta_a = (
        '<office:meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0">'
        "<dc:creator>Alice</dc:creator><meta:editing-cycles>1</meta:editing-cycles>"
        "</office:meta>"
    )
    meta_b = meta_a.replace("<dc:creator>Alice</dc:creator>", "<dc:creator>Bob</dc:creator>")
    o1, o2, o3 = tmp_path / "a.odt", tmp_path / "b.odt", tmp_path / "c.odt"
    for p, content in ((o1, meta_a), (o2, meta_a), (o3, meta_b)):
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("meta.xml", content)
    assert _diff_odf([_make_rec(o1, Bucket.ODF), _make_rec(o2, Bucket.ODF)]) == []
    odf_diffs = _diff_odf([_make_rec(o1, Bucket.ODF), _make_rec(o3, Bucket.ODF)])
    assert len(odf_diffs) == 1
    assert odf_diffs[0].field == "odf_meta_xml"


def test_csv_writer_neutralizes_leading_space_formula(tmp_path):
    """write_csv prefixes formulas hidden behind leading spaces."""
    import csv

    out = tmp_path / "report.csv"
    f = _make_finding(evidence=' =HYPERLINK("https://evil.example")')
    write_csv([f], out)
    with open(out, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows[0]["evidence"] == '\' =HYPERLINK("https://evil.example")'


def test_cli_version_guide_validation_report_warning_and_lock_contention(tmp_path, capsys):
    """Exercise CLI flags, input validation, empty-outdir report warning, and StateManager lock contention."""
    runner = CliRunner()

    res_ver = runner.invoke(app, ["--version"])
    assert res_ver.exit_code == 0
    assert __version__ in res_ver.output

    res_guide = runner.invoke(app, ["--guide"])
    assert res_guide.exit_code == 0
    assert "CHECK DEPENDENCIES" in res_guide.output

    res_bad_ds = runner.invoke(app, ["scan", str(tmp_path / "does-not-exist")])
    assert res_bad_ds.exit_code != 0

    empty_out = tmp_path / "empty-out"
    empty_out.mkdir()
    run_report_logic(empty_out, fmt="json", stdout=False, severity_threshold="info")
    assert "No stage artefacts found" in capsys.readouterr().err

    outdir = tmp_path / "locked"
    sm1 = StateManager(outdir, "/data")
    sm2 = StateManager(outdir, "/data")
    sm1.acquire_lock()
    try:
        with pytest.raises(SystemExit) as excinfo:
            sm2.acquire_lock()
        assert excinfo.value.code == 5
    finally:
        sm1.release_lock()


def test_deps_includes_file_and_colors_resolved_tags():
    """'file' is a required dependency and resolved apt/rpm/apk tags render in cyan."""
    assert "file" in DEPS and DEPS["file"][0] == "required"
    assert "[cyan]\\[apt][/cyan]" in format_hint_rich("[apt] qpdf")
    assert "[cyan]\\[rpm][/cyan]" in format_hint_rich("[rpm] qpdf")
    assert "[cyan]\\[apk][/cyan]" in format_hint_rich("[apk] qpdf")


def test_archive_bucket_covers_bzip2_and_xz():
    """bzip2/xz tarballs classify into Bucket.ARCHIVE by extension and MIME."""
    from canary_scan.lib.type_detect import detect_bucket

    for name in ("dump.tar.bz2", "dump.tbz2", "dump.tar.xz", "dump.txz"):
        assert detect_bucket(name) == Bucket.ARCHIVE
    assert detect_bucket("blob", mime="bzip2 compressed data") == Bucket.ARCHIVE
    assert detect_bucket("blob", mime="XZ compressed data") == Bucket.ARCHIVE


def test_c_email_detects_file_dns_and_office_uris(tmp_path):
    """c_email scans HTML parts for file://, dns://, and ms-officecmd/ms-msdt URIs."""
    from canary_scan.scanners.remote_refs import c_email

    eml = tmp_path / "alert.eml"
    eml.write_text(
        "From: a@example.com\n"
        "To: b@example.com\n"
        "Subject: test\n"
        "MIME-Version: 1.0\n"
        "Content-Type: text/html; charset=utf-8\n\n"
        '<a href="file://10.0.0.1/share/doc.docx">x</a>'
        '<a href="dns://tok.canarytokens.com/a">y</a>'
        '<a href="ms-msdt:/id PCWDiagnostic">z</a>',
        encoding="utf-8",
    )
    rec = _make_rec(eml, Bucket.EMAIL)
    logger = RunLogger(tmp_path / "run.log")
    findings = c_email(rec, logger)
    subcats = {f.subcategory for f in findings}
    assert "eml_file_uri" in subcats
    assert "eml_dns_uri" in subcats
    assert "ms_office_uri" in subcats
