"""Shared constants, regexes, pattern loading, and safe helpers for remote_refs scanners."""

from __future__ import annotations

import json
import re
import stat
import sys
import zipfile
from pathlib import Path

from canary_scan.lib.config import CANARYTOKEN_DOMAINS, CANARYTOKEN_PATH_PATTERNS, Severity
from canary_scan.lib.filters import _domain_match, _get_domain
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.runners import RunLogger, safe_subprocess

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
FTP_RE = re.compile(r"ftp://[^\s\"'<>]+", re.IGNORECASE)
UNC_RE = re.compile(r"\\\\[\w.-]+\\[\w.-]+")
FILE_URI_RE = re.compile(r"file://[^\s\"'<>]+", re.IGNORECASE)
DNS_URI_RE = re.compile(r"dns://[^\s\"'<>]+", re.IGNORECASE)
OFFICE_URI_RE = re.compile(r"(?:ms-officecmd://|ms-msdt:|search-ms:)[^\s\"'<>]+", re.IGNORECASE)

MAX_ARCHIVE_MEMBERS = 1000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_ZIP_MEMBER_SIZE = 20 * 1024 * 1024  # 20 MiB
MAX_ZLIB_DECOMPRESS_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_OLE_STREAM_BYTES = 20 * 1024 * 1024  # 20 MiB

TAR_EXTENSIONS = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")

XML_ENTITY_RE = re.compile(
    r"<!ENTITY\s+(?:%\s+)?\S+\s+(?:SYSTEM|PUBLIC)\s+(?:[\"'][^\"']*[\"']\s+)?[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
XML_EXTERNAL_DTD_RE = re.compile(
    r"<!DOCTYPE\s+\S+\s+(?:SYSTEM|PUBLIC)\s+(?:[\"'][^\"']*[\"']\s+)?[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)


def load_canary_patterns(path: Path | None) -> tuple[str, ...]:
    """Load user-supplied canarytoken path/domain patterns from a JSON or text file."""
    if path is None:
        return ()
    if not path.exists():
        sys.stderr.write(f"WARNING: canary-patterns file not found: {path}\n")
        return ()
    patterns: list[str] = []
    try:
        if path.suffix.lower() == ".json":
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for key in ("patterns", "domains"):
                    vals = data.get(key, [])
                    if isinstance(vals, list):
                        patterns.extend(str(v).strip() for v in vals if str(v).strip())
            elif isinstance(data, list):
                patterns.extend(str(v).strip() for v in data if str(v).strip())
            else:
                sys.stderr.write(f"WARNING: unsupported JSON structure in canary-patterns file {path}\n")
        else:
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)
    except Exception as e:
        sys.stderr.write(f"WARNING: failed to load canary-patterns file {path}: {e}\n")
        return ()
    # Deduplicate preserving order
    return tuple(dict.fromkeys(patterns))


def _read_zip_member_bounded(z: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes | None:
    """Read a ZIP member up to ``max_bytes``; return None if it exceeds the cap."""
    chunks: list[bytes] = []
    total = 0
    with z.open(info, "r") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
    return b"".join(chunks)


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    ext_attr = getattr(info, "external_attr", 0)
    return isinstance(ext_attr, int) and stat.S_ISLNK(ext_attr >> 16)


def _clean_url(url: str, extra_patterns: tuple[str, ...] = ()) -> tuple[str, bool]:
    cleaned = url.strip().strip("><\"'").rstrip(");,")
    is_canary = False
    for pattern in CANARYTOKEN_PATH_PATTERNS:
        if pattern in cleaned:
            is_canary = True
            idx = cleaned.find(pattern)
            cleaned = cleaned[:idx].strip()
            if not cleaned.endswith("/"):
                cleaned += "/"
            return cleaned, is_canary
    domain = _get_domain(cleaned)
    if domain and _domain_match(domain, set(CANARYTOKEN_DOMAINS)):
        return cleaned, True
    if extra_patterns:
        lowered = cleaned.lower()
        for pat in extra_patterns:
            pat_l = pat.strip().lower()
            if not pat_l:
                continue
            if pat_l in lowered or (domain and _domain_match(domain, {pat_l})):
                return cleaned, True
    return cleaned, False


def _scan_raw_text(
    rec: FileRecord,
    text: str,
    tool: str,
    subcategory: str,
    severity: Severity,
    confidence: float,
    category: str = "active_url",
    extra_patterns: tuple[str, ...] = (),
) -> list[Finding]:
    findings: list[Finding] = []
    # 1. HTTP/S URLs
    for url in URL_RE.findall(text):
        cleaned, is_canary = _clean_url(url, extra_patterns=extra_patterns)
        if not cleaned:
            continue
        if is_canary:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "active_url",
                    "canarytoken",
                    f"Canarytoken detected: {cleaned}",
                    cleaned,
                    tool,
                    Severity.CRITICAL,
                    1.0,
                )
            )
        else:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    category,
                    subcategory,
                    f"{rec.bucket.upper()} references external URL: {cleaned}",
                    cleaned,
                    tool,
                    severity,
                    confidence,
                )
            )
    # 2. FTP URLs
    for ftp in FTP_RE.findall(text):
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                f"{subcategory}_ftp",
                f"{rec.bucket.upper()} references external FTP path: {ftp}",
                ftp,
                tool,
                severity,
                confidence,
            )
        )
    # 3. UNC Paths
    for unc in UNC_RE.findall(text):
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                "unc_path",
                f"{rec.bucket.upper()} references external UNC path: {unc}",
                unc,
                tool,
                Severity.CRITICAL,
                0.9,
            )
        )
    # 4. file:// URIs
    for file_uri in FILE_URI_RE.findall(text):
        cleaned = file_uri.strip().strip("><\"'").rstrip(");,")
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                f"{subcategory}_file_uri",
                f"{rec.bucket.upper()} references file:// URI: {cleaned}",
                cleaned,
                tool,
                Severity.HIGH,
                0.85,
            )
        )
    # 5. dns:// URIs
    for dns_uri in DNS_URI_RE.findall(text):
        cleaned = dns_uri.strip().strip("><\"'").rstrip(");,")
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                f"{subcategory}_dns_uri",
                f"{rec.bucket.upper()} references dns:// URI: {cleaned}",
                cleaned,
                tool,
                Severity.CRITICAL,
                0.9,
            )
        )
    # 6. Office / Windows handler URIs (ms-officecmd://, ms-msdt:, search-ms:)
    for office_uri in OFFICE_URI_RE.findall(text):
        cleaned = office_uri.strip().strip("><\"'").rstrip(");,")
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                "ms_office_uri",
                f"{rec.bucket.upper()} references handler URI: {cleaned}",
                cleaned,
                tool,
                Severity.CRITICAL,
                0.95,
            )
        )
    return findings


def _scan_xml_entities(rec: FileRecord, raw: str, subcategory_prefix: str = "") -> list[Finding]:
    """Scan raw XML/SVG text for external entities, parameter entities, PUBLIC entities, and external DTDs."""
    findings: list[Finding] = []
    sub_xxe = f"{subcategory_prefix}xxe" if subcategory_prefix else "xxe"
    sub_dtd = f"{subcategory_prefix}external_dtd" if subcategory_prefix else "external_dtd"
    for m in XML_ENTITY_RE.finditer(raw):
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "external_entity",
                sub_xxe,
                f"XML external entity (XXE): {m.group(1)}",
                m.group(1),
                "regex",
                Severity.CRITICAL,
                0.85,
            )
        )
    for m in XML_EXTERNAL_DTD_RE.finditer(raw):
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "external_entity",
                sub_dtd,
                f"XML external DTD reference: {m.group(1)}",
                m.group(1),
                "regex",
                Severity.CRITICAL,
                0.85,
            )
        )
    return findings


def _read_text(path: str) -> str:
    try:
        p = Path(path)
        if p.stat().st_size > 50 * 1024 * 1024:
            return ""
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _read_bytes(path: str) -> bytes:
    try:
        p = Path(path)
        if p.stat().st_size > 50 * 1024 * 1024:
            return b""
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return b""


def _quick_mime(path: str, logger: RunLogger | None = None) -> str:
    result = safe_subprocess(["file", "-b", "--", path], logger=logger, timeout=10)
    return result.stdout.strip() if result.returncode == 0 else ""
