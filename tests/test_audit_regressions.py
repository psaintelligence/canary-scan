"""Regression tests for audit correctness, security hardening, and robustness fixes."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path
from unittest.mock import MagicMock, patch

from canary_scan.lib.config import DEPS, METADATA_CACHE_FILE, Bucket
from canary_scan.lib.deps import check_dependencies
from canary_scan.lib.models import FileRecord
from canary_scan.lib.orchestrator import _load_metadata
from canary_scan.lib.runners import RunLogger, resolve_tool_cmd, safe_subprocess
from canary_scan.lib.state import StateManager
from canary_scan.scanners.embedded import run as run_embedded
from canary_scan.scanners.inventory import scan_datasource
from canary_scan.scanners.metadata import _process_record as process_metadata_record
from canary_scan.scanners.metadata import _save_metadata_cache
from canary_scan.scanners.remote_refs import (
    MAX_ZLIB_DECOMPRESS_BYTES,
    _extract_archive,
    _safe_tar_members,
    _safe_zip_members,
    c_image,
    c_odf,
    c_ooxml,
    c_pdf,
    c_xml,
)
from canary_scan.scanners.remote_refs import run as run_remote_refs
from canary_scan.scanners.stego import run as run_stego
from canary_scan.scanners.stego import scan_image
from canary_scan.scanners.uniqueness import _diff_images, _diff_metadata, _diff_ooxml


def _make_rec(filepath: Path, bucket: Bucket, sha256: str = "abc123") -> FileRecord:
    return FileRecord(
        path=str(filepath),
        sha256=sha256,
        size=100,
        mtime="2026-01-01T00:00:00",
        mime="",
        bucket=bucket,
        extension=filepath.suffix.lower(),
    )


def test_clean_pdf_no_pdfid_false_positives(tmp_path):
    """A clean PDF with count 0 on all pdfid keywords must produce ZERO pdfid alerts."""
    from reportlab.pdfgen import canvas

    pdf_path = tmp_path / "clean.pdf"
    c = canvas.Canvas(str(pdf_path))
    c.drawString(100, 700, "Completely benign document without links or scripts.")
    c.save()

    rec = _make_rec(pdf_path, Bucket.PDF)
    logger = RunLogger(tmp_path / "test.log")
    findings = c_pdf(rec, logger)

    pdfid_findings = [f for f in findings if f.tool == "pdfid"]
    assert pdfid_findings == []


def test_metadata_strips_exiftool_group_prefix(tmp_path):
    """ExifTool -G keys like PDF:Author, XMP:DocumentID, PDF:Producer must match."""
    f = tmp_path / "sample.jpg"
    f.write_bytes(b"fake")
    rec = _make_rec(f, Bucket.IMAGE)
    logger = RunLogger(tmp_path / "test.log")

    exif_payload = json.dumps(
        [
            {
                "SourceFile": str(f),
                "PDF:Author": "Jane Doe",
                "XMP:DocumentID": "uuid:1234-5678",
                "PDF:Producer": "CustomTool https://tracker.example/callback",
                "EXIF:GPSPosition": "37.7749 N, 122.4194 W",
            }
        ]
    )
    mock_res = MagicMock(returncode=0, stdout=exif_payload, stderr="")
    with patch("canary_scan.lib.runners.subprocess.run", return_value=mock_res):
        _, fields, findings = process_metadata_record(rec, logger)

    assert fields is not None
    categories = {(x.category, x.subcategory) for x in findings}
    assert ("metadata_pii", "author") in categories
    assert ("metadata_pii", "gpsposition") in categories
    assert ("metadata_unique", "documentid") in categories
    assert ("active_url", "producer") in categories


def test_uniqueness_strips_exiftool_group_prefix(tmp_path):
    """_diff_images and _diff_metadata must match Group:Key ExifTool fields."""
    img1 = _make_rec(tmp_path / "a.png", Bucket.IMAGE, sha256="111")
    img2 = _make_rec(tmp_path / "b.png", Bucket.IMAGE, sha256="222")
    logger = RunLogger(tmp_path / "test.log")

    meta_imgs = {
        img1.path: {"File:ImageWidth": 800, "File:ImageHeight": 600, "XMP:DocumentID": "doc-1"},
        img2.path: {"File:ImageWidth": 800, "File:ImageHeight": 601, "XMP:DocumentID": "doc-2"},
    }
    with patch("canary_scan.scanners.uniqueness.safe_subprocess") as mock_sub:
        mock_sub.return_value = MagicMock(returncode=0, stdout="", stderr="0")
        img_diffs = _diff_images([img1, img2], meta_imgs, logger)
    assert any(d.field == "image_dimensions" for d in img_diffs)
    # Different dimensions should not even trigger ImageMagick compare
    mock_sub.assert_not_called()

    meta_diffs = _diff_metadata([img1, img2], meta_imgs)
    assert any(d.field == "documentid" for d in meta_diffs)


def test_diff_ooxml_identical_docs_no_false_positive(tmp_path):
    """Identical OOXML docs containing both guid and revision must NOT produce a diff."""
    core_same = (
        '<?xml version="1.0"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties">'
        "<cp:guid>{AAA-111}</cp:guid><cp:revision>3</cp:revision>"
        "</cp:coreProperties>"
    )
    core_diff_rev = core_same.replace("<cp:revision>3</cp:revision>", "<cp:revision>4</cp:revision>")

    d1 = tmp_path / "doc1.docx"
    d2 = tmp_path / "doc2.docx"
    d3 = tmp_path / "doc3.docx"
    for p, content in ((d1, core_same), (d2, core_same), (d3, core_diff_rev)):
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("docProps/core.xml", content)

    r1 = _make_rec(d1, Bucket.OOXML)
    r2 = _make_rec(d2, Bucket.OOXML)
    r3 = _make_rec(d3, Bucket.OOXML)

    assert _diff_ooxml([r1, r2]) == []
    diffs = _diff_ooxml([r1, r3])
    assert len(diffs) == 1
    assert diffs[0].field == "core_xml_guid_revision"


def test_metadata_cache_persists_across_resume(tmp_path):
    """Persisted metadata cache is loaded by orchestrator._load_metadata on --resume / standalone uniqueness."""
    outdir = tmp_path / ".canary-scan"
    sample_meta = {"/data/doc1.pdf": {"PDF:PageCount": 5, "PDF:Producer": "ReportLab", "XMP:DocumentID": "id-1"}}
    _save_metadata_cache(sample_meta, outdir)

    assert (outdir / METADATA_CACHE_FILE).exists()
    loaded = _load_metadata(outdir)
    assert loaded == sample_meta


def test_tar_rejects_symlinks_hardlinks_devices_fifos(tmp_path):
    """_safe_tar_members and _extract_archive reject symlinks, hardlinks, FIFOs, and devices."""
    tar_path = tmp_path / "evil.tar"
    with tarfile.open(tar_path, "w") as tf:
        # Regular file (safe)
        reg = tarfile.TarInfo("good.txt")
        data = b"hello"
        reg.size = len(data)
        tf.addfile(reg, io.BytesIO(data))

        # Symlink (must reject)
        sym = tarfile.TarInfo("link.txt")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)

        # Hardlink (must reject)
        lnk = tarfile.TarInfo("hard.txt")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "good.txt"
        tf.addfile(lnk)

        # FIFO (must reject)
        fifo = tarfile.TarInfo("pipe.fifo")
        fifo.type = tarfile.FIFOTYPE
        tf.addfile(fifo)

        # Char device (must reject)
        dev = tarfile.TarInfo("null.dev")
        dev.type = tarfile.CHRTYPE
        tf.addfile(dev)

    dest = tmp_path / "extract"
    dest.mkdir()
    with tarfile.open(tar_path) as tf:
        safe = _safe_tar_members(tf, dest)
    assert [m.name for m in safe] == ["good.txt"]

    logger = RunLogger(tmp_path / "test.log")
    extracted = _extract_archive(str(tar_path), dest, logger)
    assert len(extracted) == 1
    assert Path(extracted[0]).name == "good.txt"


def test_zip_rejects_symlinks_and_enforces_caps(tmp_path):
    """_safe_zip_members rejects symlinks and enforces member-count and total-byte caps."""
    zip_path = tmp_path / "mixed.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("ok1.txt", "a" * 50)
        z.writestr("ok2.txt", "b" * 50)
        z.writestr("ok3.txt", "c" * 50)
        sym_info = zipfile.ZipInfo("evil_link")
        sym_info.create_system = 3  # Unix
        sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(sym_info, "/etc/passwd")

    dest = tmp_path / "dest"
    dest.mkdir()
    with zipfile.ZipFile(zip_path) as z:
        all_safe = _safe_zip_members(z, dest)
        assert "evil_link" not in [m.filename for m in all_safe]
        assert len(all_safe) == 3

        capped_count = _safe_zip_members(z, dest, max_members=2)
        assert len(capped_count) == 2

        capped_bytes = _safe_zip_members(z, dest, max_total_bytes=80)
        assert len(capped_bytes) == 1


def test_ooxml_and_odf_enforce_caps(tmp_path):
    """c_ooxml and c_odf stop cleanly when member cap is exceeded."""
    docx_path = tmp_path / "many.docx"
    with zipfile.ZipFile(docx_path, "w") as z:
        for i in range(5):
            z.writestr(f"word/part{i}.xml", f"<w:t>http://example{i}.com/a</w:t>")

    rec = _make_rec(docx_path, Bucket.OOXML)
    logger = RunLogger(tmp_path / "test.log")
    with patch("canary_scan.scanners.remote_refs.MAX_ARCHIVE_MEMBERS", 2):
        findings = c_ooxml(rec, logger)
    assert len(findings) == 2

    odt_path = tmp_path / "big.odt"
    with zipfile.ZipFile(odt_path, "w") as z:
        z.writestr("content.xml", "<text>http://tracker.example/odf</text>")
    rec_odf = _make_rec(odt_path, Bucket.ODF)
    with patch("canary_scan.scanners.remote_refs.MAX_ZIP_MEMBER_SIZE", 5):
        findings_odf = c_odf(rec_odf, logger)
    assert findings_odf == []


def test_7z_extract_flags_and_symlink_validation(tmp_path):
    """_extract_archive passes -snl and -p to 7z and excludes symlinks from extracted tree."""
    archive = tmp_path / "test.7z"
    archive.write_bytes(b"7z\xbc\xaf\x27\x1c")
    dest = tmp_path / "out"
    logger = RunLogger(tmp_path / "test.log")

    def fake_7z(cmd, **kwargs):
        if cmd[:4] == ["7z", "l", "-slt", "-p"]:
            assert "--" in cmd
            listing = "----------\nPath = real.txt\nFolder = -\nSize = 5\nEncrypted = -\n"
            return MagicMock(returncode=0, stdout=listing, stderr="")
        assert cmd[:4] == ["7z", "x", "-snl", "-p"]
        assert "--" in cmd
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "real.txt").write_text("hello", encoding="utf-8")
        os.symlink("/etc/passwd", dest / "bad_link")
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("canary_scan.scanners.remote_refs.safe_subprocess", side_effect=fake_7z):
        extracted = _extract_archive(str(archive), dest, logger)

    assert [Path(p).name for p in extracted] == ["real.txt"]
    assert not (dest / "bad_link").exists()


def test_pdf_zlib_decompression_is_capped(tmp_path):
    """A highly compressible PDF stream (zlib bomb) is capped at MAX_ZLIB_DECOMPRESS_BYTES."""
    # 2 MiB of zeros compresses to ~2 KiB; patch cap down to 1024 bytes to verify truncation
    payload = b"A" * 5000 + b" https://beyond-cap.example/secret"
    compressed = zlib.compress(payload)
    pdf_path = tmp_path / "bomb.pdf"
    pdf_path.write_bytes(
        b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\n%%EOF"
    )

    rec = _make_rec(pdf_path, Bucket.PDF)
    logger = RunLogger(tmp_path / "test.log")
    assert MAX_ZLIB_DECOMPRESS_BYTES > 0
    with patch("canary_scan.scanners.remote_refs.MAX_ZLIB_DECOMPRESS_BYTES", 1024):
        findings = c_pdf(rec, logger)
    assert not any("beyond-cap.example" in f.evidence for f in findings)


def test_svg_xxe_and_case_insensitive_extension(tmp_path):
    """SVG with XXE/DTD (and uppercase .SVG) must emit external_entity instead of swallowing exception."""
    svg_path = tmp_path / "EVIL.SVG"
    svg_path.write_text(
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE svg [ <!ENTITY xxe SYSTEM "https://evil.example/svg-xxe"> ]>\n'
        '<svg xmlns="http://www.w3.org/2000/svg"><text>&xxe;</text></svg>\n',
        encoding="utf-8",
    )
    rec = FileRecord(
        path=str(svg_path),
        sha256="abc",
        size=100,
        mtime="2026-01-01T00:00:00",
        mime="image/svg+xml",
        bucket=Bucket.IMAGE,
        extension=".SVG",
    )
    logger = RunLogger(tmp_path / "test.log")
    findings = c_image(rec, logger)
    ext_ent = [f for f in findings if f.category == "external_entity"]
    assert len(ext_ent) >= 1
    assert any("evil.example/svg-xxe" in f.evidence for f in ext_ent)


def test_xml_param_entity_public_dtd_and_xslt_on_error(tmp_path):
    """c_xml detects parameter entities, PUBLIC entities, external DTDs, and XSLT document() even when XML errors."""
    xml_path = tmp_path / "tricky.xml"
    xml_path.write_text(
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE root SYSTEM "https://evil.example/ext.dtd" [\n'
        '  <!ENTITY % param SYSTEM "https://evil.example/param.dtd">\n'
        '  <!ENTITY pub PUBLIC "-//W3C//DTD" "https://evil.example/pub.dtd">\n'
        "]>\n"
        "<xsl:value-of select=\"document('https://evil.example/xslt.xml')\"/>\n",
        encoding="utf-8",
    )
    rec = _make_rec(xml_path, Bucket.XML)
    findings = c_xml(rec)
    evidences = {f.evidence for f in findings if f.category == "external_entity"}
    assert "https://evil.example/ext.dtd" in evidences
    assert "https://evil.example/param.dtd" in evidences
    assert "https://evil.example/pub.dtd" in evidences
    assert "https://evil.example/xslt.xml" in evidences


def test_inventory_skips_symlinks_and_fifos(tmp_path):
    """scan_datasource skips symlinks and FIFOs and only returns regular files."""
    real_file = tmp_path / "real.txt"
    real_file.write_text("ok", encoding="utf-8")
    os.symlink(real_file, tmp_path / "sym.txt")
    os.mkfifo(tmp_path / "pipe.fifo")

    found = scan_datasource(str(tmp_path))
    assert found == [str(real_file)]


def test_stego_steghide_and_stegseek_and_wav_routing(tmp_path):
    """steghide info requires embedded-file evidence, stegseek uses temp dir + --, and .wav is scanned."""
    jpg = tmp_path / "clean.jpg"
    jpg.write_bytes(b"\xff\xd8\xff\xd9")
    rec_jpg = _make_rec(jpg, Bucket.IMAGE)
    logger = RunLogger(tmp_path / "test.log")

    # Clean file: returncode 0 without 'embedded file' must NOT alert
    def fake_clean(cmd, **kwargs):
        if cmd[0] == "steghide":
            assert cmd[:5] == ["steghide", "info", "-p", "", "--"]
            return MagicMock(returncode=0, stdout="clean.jpg:\n  format: jpeg\n  capacity: 1.0 KB\n", stderr="")
        return MagicMock(returncode=1, stdout="", stderr="", stdout_bytes=b"")

    with patch("canary_scan.scanners.stego.safe_subprocess", side_effect=fake_clean):
        findings = scan_image(rec_jpg, logger, crack_steg=None)
    assert not any(f.subcategory == "steghide" for f in findings)

    # Carrier + stegseek cracking writes into temp dir, not cwd
    calls: list[tuple[list[str], str | None]] = []

    def fake_carrier(cmd, **kwargs):
        calls.append((list(cmd), kwargs.get("cwd")))
        if cmd[0] == "steghide":
            return MagicMock(returncode=0, stdout='  embedded file "secret.txt":\n  size: 10 Byte\n', stderr="")
        if cmd[0] == "stegseek":
            assert cmd[1] == "--"
            out_path = Path(cmd[4])
            assert kwargs.get("cwd") == str(out_path.parent)
            out_path.write_text("cracked", encoding="utf-8")
            return MagicMock(returncode=0, stdout="Found passphrase: secret", stderr="")
        return MagicMock(returncode=1, stdout="", stderr="", stdout_bytes=b"")

    with patch("canary_scan.scanners.stego.safe_subprocess", side_effect=fake_carrier):
        findings2 = scan_image(rec_jpg, logger, crack_steg="/wordlists/rockyou.txt")
    assert any(f.subcategory == "steghide" for f in findings2)
    assert any(f.subcategory == "stegseek" for f in findings2)

    # .wav file in OTHER/SPECIALIZED bucket is still routed in stego.run()
    from concurrent.futures import ThreadPoolExecutor

    wav = tmp_path / "audio.wav"
    wav.write_bytes(b"RIFF")
    rec_wav = _make_rec(wav, Bucket.OTHER)
    outdir = tmp_path / ".canary-scan"
    outdir.mkdir()
    with (
        patch("canary_scan.scanners.stego.ProcessPoolExecutor", ThreadPoolExecutor),
        patch("canary_scan.scanners.stego._process_stego_record", return_value=[]) as mock_proc,
    ):
        run_stego([rec_wav], outdir, logger, workers=1)
    mock_proc.assert_called_once()


def test_keep_tmp_honored_in_embedded_and_remote_refs(tmp_path):
    """embedded.run and remote_refs.run clean up extraction dirs unless keep_tmp=True."""
    outdir = tmp_path / ".canary-scan"
    outdir.mkdir()
    logger = RunLogger(outdir / "canary-scan.log")

    run_embedded([], outdir, logger, workers=1, keep_tmp=False)
    assert not (outdir / "canary-scan-embedded").exists()

    run_embedded([], outdir, logger, workers=1, keep_tmp=True)
    assert (outdir / "canary-scan-embedded").exists()

    run_remote_refs([], outdir, logger, workers=1, keep_tmp=False)
    assert not (outdir / "canary-scan-extract").exists()

    run_remote_refs([], outdir, logger, workers=1, keep_tmp=True)
    assert (outdir / "canary-scan-extract").exists()


def test_safe_subprocess_timeout_bytes_and_oletools_fallback():
    """safe_subprocess decodes bytes on TimeoutExpired and resolve_tool_cmd falls back to python -m."""
    exc = subprocess.TimeoutExpired(cmd=["cmd"], timeout=1, output=b"partial\xffout", stderr=b"err\xfe")
    with patch("canary_scan.lib.runners.subprocess.run", side_effect=exc):
        res = safe_subprocess(["cmd"], timeout=1)
    assert res.timed_out is True
    assert res.returncode == -1
    assert isinstance(res.stdout, str) and "partial" in res.stdout
    assert isinstance(res.stderr, str) and "err" in res.stderr

    with patch("canary_scan.lib.runners.shutil.which", return_value=None):
        assert resolve_tool_cmd("olevba") == [sys.executable, "-m", "oletools.olevba"]
        assert resolve_tool_cmd("oleobj") == [sys.executable, "-m", "oletools.oleobj"]
        assert resolve_tool_cmd("rtfobj") == [sys.executable, "-m", "oletools.rtfobj"]


def test_state_save_atomic(tmp_path):
    """StateManager.save writes atomically and leaves no leftover temp files."""
    outdir = tmp_path / ".canary-scan"
    sm = StateManager(outdir, "/data")
    sm.load()
    sm.save()
    assert (outdir / "canary-scan-state.json").exists()
    assert list(outdir.glob("*.tmp")) == []


def test_deps_no_phantom_required_and_specialized_modules():
    """Phantom tools are removed from DEPS and specialized Python packages are detected via find_spec."""
    for phantom in ("pdftotext", "pdftohtml", "rg", "unzip", "peepdf"):
        assert phantom not in DEPS
    assert DEPS["extract_msg"][0] == "required"
    assert DEPS["liblnk-python"][0] == "required"
    assert DEPS["liblnk-python"][1] == "[pip] liblnk-python"

    with patch("canary_scan.lib.deps.shutil.which", return_value=None):
        status = check_dependencies(enable_specialized=True)
    found_names = {d.name for d in status["found"]}
    # fonttools, pydicom, mutagen are installed in our test/specialized env or checked via importlib
    for mod in ("fonttools", "pydicom", "mutagen"):
        all_names = {d.name for d in status["found"] + status["missing_optional"] + status["missing_required"]}
        assert mod in all_names
    # When find_spec returns truthy, specialized Python deps report as found
    with (
        patch("canary_scan.lib.deps.shutil.which", return_value=None),
        patch("importlib.util.find_spec", return_value=object()),
    ):
        status_all = check_dependencies(enable_specialized=True)
    found_all = {d.name for d in status_all["found"]}
    assert {"fonttools", "pydicom", "mutagen"}.issubset(found_all)
    assert isinstance(found_names, set)
