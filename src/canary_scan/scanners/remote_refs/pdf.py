"""PDF remote-reference and active-content scanner (in-process single-pass)."""

from __future__ import annotations

import re
import zlib

from canary_scan.lib.config import Severity
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.pdf_inspect import inspect_pdf_objects, pdfid_keyword_counts
from canary_scan.lib.runners import RunLogger
from canary_scan.scanners.remote_refs.common import _read_bytes, _scan_raw_text

PDFID_KEYWORDS = (
    "/JS",
    "/JavaScript",
    "/OpenAction",
    "/AA",
    "/URI",
    "/Launch",
    "/GoToR",
    "/EmbeddedFile",
    "/XFA",
    "/RichMedia",
)

_PDF_STREAM_RE = re.compile(rb"stream[\r\n\s]+(.*?)[\r\n\s]+endstream", re.DOTALL)


def c_pdf(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    from canary_scan.scanners import remote_refs as _pkg

    findings: list[Finding] = []
    max_zlib = _pkg.MAX_ZLIB_DECOMPRESS_BYTES

    # Incremental update detection
    raw_bytes = _read_bytes(rec.path)
    if raw_bytes:
        eof_count = raw_bytes.count(b"%%EOF")
        if eof_count > 1:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "incremental_update",
                    "pdf_incremental",
                    f"PDF contains {eof_count} incremental updates (%%EOF markers)",
                    f"%%EOF count: {eof_count}",
                    "canary-scan",
                    Severity.MEDIUM,
                    0.8,
                )
            )

        # In-memory stream extraction with upper byte cap to prevent zlib bombs
        for m in _PDF_STREAM_RE.finditer(raw_bytes):
            stream_data = m.group(1)
            for wbits in (None, -15):
                try:
                    decomp = zlib.decompressobj() if wbits is None else zlib.decompressobj(wbits)
                    decompressed = decomp.decompress(stream_data, max_zlib)
                    decomp_text = decompressed.decode("utf-8", errors="ignore")
                    findings.extend(
                        _scan_raw_text(
                            rec,
                            decomp_text,
                            "pdf-stream-decompressor",
                            "pdf_stream_url",
                            Severity.CRITICAL,
                            0.9,
                            extra_patterns=extra_patterns,
                        )
                    )
                except zlib.error:
                    pass

        # Raw bytes scan (plain text URLs/UNCs/handler URIs)
        raw_text = raw_bytes.decode("utf-8", errors="ignore")
        findings.extend(
            _scan_raw_text(
                rec,
                raw_text,
                "pdf-raw-scanner",
                "pdf_raw_url",
                Severity.CRITICAL,
                0.9,
                extra_patterns=extra_patterns,
            )
        )

    # In-process pdfid keyword counts (zero subprocess overhead)
    counts = pdfid_keyword_counts(rec.path)
    for keyword, count in counts.items():
        if count <= 0:
            continue
        line = f"{keyword} {count}"
        if keyword == "/Encrypt":
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "encrypted_file",
                    "pdf_encrypt",
                    "PDF is encrypted / password-protected (/Encrypt dictionary present)",
                    line,
                    "pdfid",
                    Severity.MEDIUM,
                    0.9,
                )
            )
        elif keyword in PDFID_KEYWORDS:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "javascript"
                    if keyword in ("/JS", "/JavaScript")
                    else "open_action"
                    if keyword in ("/OpenAction", "/AA")
                    else "active_url",
                    keyword,
                    f"PDF contains suspicious element: {line}",
                    line,
                    "pdfid",
                    Severity.HIGH if keyword in ("/JS", "/JavaScript") else Severity.CRITICAL,
                    0.8,
                )
            )

    # Single-pass in-process pdf-parser inspection (replaces 7 subprocess spawns)
    matched_objects = inspect_pdf_objects(
        rec.path,
        keywords=("/URI", "/Launch", "/GoToR", "/AcroForm", "/OCProperties", "/OCG", "/Sig"),
    )
    emitted_flags: set[str] = set()
    for obj in matched_objects:
        if obj.keywords & {"/URI", "/Launch", "/GoToR"}:
            findings.extend(
                _scan_raw_text(
                    rec,
                    obj.raw_text,
                    "pdf-parser",
                    "uri_action",
                    Severity.CRITICAL,
                    0.9,
                    extra_patterns=extra_patterns,
                )
            )
        if "/Encrypt" in obj.keywords and "/Encrypt" not in emitted_flags and counts.get("/Encrypt", 0) <= 0:
            emitted_flags.add("/Encrypt")
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "encrypted_file",
                    "pdf_encrypt",
                    "PDF is encrypted / password-protected (/Encrypt dictionary present)",
                    "/Encrypt found in PDF trailer",
                    "pdf-parser",
                    Severity.MEDIUM,
                    0.9,
                )
            )
        if "/AcroForm" in obj.keywords and "/AcroForm" not in emitted_flags:
            emitted_flags.add("/AcroForm")
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "form_field",
                    "pdf_form",
                    "PDF contains form fields (/AcroForm interactive form catalog)",
                    "/AcroForm found in PDF structure",
                    "pdf-parser",
                    Severity.MEDIUM,
                    0.7,
                )
            )
        for oc_kw in ("/OCProperties", "/OCG"):
            if oc_kw in obj.keywords and oc_kw not in emitted_flags:
                emitted_flags.add(oc_kw)
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "watermark",
                        "pdf_ocg",
                        f"PDF contains Optional Content Groups / Watermark Layers ({oc_kw})",
                        f"{oc_kw} found in PDF structure",
                        "pdf-parser",
                        Severity.HIGH,
                        0.7,
                    )
                )
        if "/Sig" in obj.keywords and "/Sig" not in emitted_flags:
            emitted_flags.add("/Sig")
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "suspicious_metadata_field",
                    "pdf_signature",
                    "PDF contains digital signature object (/Sig)",
                    "/Sig found in PDF structure",
                    "pdf-parser",
                    Severity.INFO,
                    0.6,
                )
            )

    return findings
