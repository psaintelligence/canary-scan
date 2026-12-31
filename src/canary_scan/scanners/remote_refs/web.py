"""Web, email, image/SVG, CSV/TSV, and XML remote-reference scanners."""

from __future__ import annotations

import csv
import email
import json
import re
from pathlib import Path

from canary_scan.lib.config import Severity
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.runners import RunLogger
from canary_scan.scanners.remote_refs.common import (
    DNS_URI_RE,
    FILE_URI_RE,
    FTP_RE,
    OFFICE_URI_RE,
    UNC_RE,
    URL_RE,
    _clean_url,
    _read_text,
    _scan_raw_text,
    _scan_xml_entities,
)


def _tag_for_url(raw: str, url_or_pos: str | int) -> str:
    idx = url_or_pos if isinstance(url_or_pos, int) else raw.find(url_or_pos)
    if idx < 0:
        return ""
    before = raw[:idx].rsplit("<", 1)
    if len(before) == 2 and ">" not in before[1]:
        parts = before[1].split()
        return parts[0].lower().strip("/") if parts else ""
    return ""


def _is_tracking_pixel(raw: str, url: str) -> bool:
    m = re.search(r"<img[^>]*src\s*=\s*[\"']" + re.escape(url) + r"[\"'][^>]*>", raw, re.IGNORECASE)
    if not m:
        return False
    tag = m.group(0).lower()
    if any(
        token in tag
        for token in (
            'width="1"',
            "width='1'",
            "width=1",
            'width="0"',
            "width='0'",
            "width=0",
            'height="1"',
            "height='1'",
            "height=1",
            'height="0"',
            "height='0'",
            "height=0",
        )
    ):
        return True
    return bool(re.search(r"(?:width|height)\s*:\s*[01]px|display\s*:\s*none|visibility\s*:\s*hidden", tag))


def c_html(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []

    if rec.path.lower().endswith((".mht", ".mhtml")):
        try:
            with open(rec.path, "rb") as f:
                msg = email.message_from_binary_file(f)
            for header, value in msg.items():
                if header.lower() == "content-location":
                    findings.extend(
                        _scan_raw_text(
                            rec,
                            value,
                            "mhtml",
                            "header_content_location",
                            Severity.HIGH,
                            0.8,
                            extra_patterns=extra_patterns,
                        )
                    )
            for part in msg.walk():
                for p_hdr, p_val in part.items():
                    if p_hdr.lower() == "content-location":
                        findings.extend(
                            _scan_raw_text(
                                rec,
                                p_val,
                                "mhtml",
                                "part_content_location",
                                Severity.HIGH,
                                0.8,
                                extra_patterns=extra_patterns,
                            )
                        )
                body = part.get_payload(decode=True)
                if isinstance(body, bytes):
                    body_text = body.decode("utf-8", errors="replace")
                    findings.extend(
                        _scan_raw_text(
                            rec, body_text, "mhtml", "part_body", Severity.HIGH, 0.8, extra_patterns=extra_patterns
                        )
                    )
        except Exception as e:
            logger.log(f"MHTML parsing error on {rec.path}: {e}")
        return findings

    raw = _read_text(rec.path)
    if not raw:
        return findings
    lowered = raw.lower()
    for m in URL_RE.finditer(raw):
        cleaned, is_canary = _clean_url(m.group(0), extra_patterns=extra_patterns)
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
                    "regex",
                    Severity.CRITICAL,
                    1.0,
                )
            )
            continue
        tag = _tag_for_url(raw, m.start())
        if tag in ("img",):
            if _is_tracking_pixel(raw, cleaned):
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "tracking_pixel",
                        "img_beacon",
                        f"HTML tracking pixel image: {cleaned}",
                        cleaned,
                        "regex",
                        Severity.CRITICAL,
                        0.9,
                    )
                )
            else:
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "active_url",
                        "img",
                        f"HTML external image: {cleaned}",
                        cleaned,
                        "regex",
                        Severity.HIGH,
                        0.7,
                    )
                )
        elif tag in ("script",):
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "javascript",
                    "script_src",
                    f"HTML external script: {cleaned}",
                    cleaned,
                    "regex",
                    Severity.CRITICAL,
                    0.9,
                )
            )
        elif tag in ("iframe",):
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "active_url",
                    "iframe",
                    f"HTML iframe: {cleaned}",
                    cleaned,
                    "regex",
                    Severity.CRITICAL,
                    0.9,
                )
            )
        else:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "active_url",
                    tag or "link",
                    f"HTML references URL in <{tag}>: {cleaned}",
                    cleaned,
                    "regex",
                    Severity.MEDIUM,
                    0.6,
                )
            )
    for ftp in FTP_RE.findall(raw):
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                "ftp",
                f"HTML references FTP: {ftp}",
                ftp,
                "regex",
                Severity.HIGH,
                0.7,
            )
        )
    for unc in UNC_RE.findall(raw):
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                "unc_path",
                f"HTML references UNC path: {unc}",
                unc,
                "regex",
                Severity.CRITICAL,
                0.9,
            )
        )
    for file_uri in FILE_URI_RE.findall(raw):
        cleaned = file_uri.strip().strip("><\"'").rstrip(");,")
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                "html_file_uri",
                f"HTML references file:// URI: {cleaned}",
                cleaned,
                "regex",
                Severity.HIGH,
                0.85,
            )
        )
    for dns_uri in DNS_URI_RE.findall(raw):
        cleaned = dns_uri.strip().strip("><\"'").rstrip(");,")
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                "html_dns_uri",
                f"HTML references dns:// URI: {cleaned}",
                cleaned,
                "regex",
                Severity.CRITICAL,
                0.9,
            )
        )
    for office_uri in OFFICE_URI_RE.findall(raw):
        cleaned = office_uri.strip().strip("><\"'").rstrip(");,")
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "active_url",
                "ms_office_uri",
                f"HTML references handler URI: {cleaned}",
                cleaned,
                "regex",
                Severity.CRITICAL,
                0.95,
            )
        )
    if "ping=" in lowered:
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "tracking_pixel",
                "ping",
                "HTML contains ping= attribute (tracker)",
                "ping=",
                "regex",
                Severity.HIGH,
                0.7,
            )
        )
    return findings


def c_email(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with open(rec.path, "rb") as f:
            msg = email.message_from_binary_file(f)
    except OSError:
        return findings

    disposition = msg.get("Disposition-Notification-To", "")
    for header, value in msg.items():
        header_lower = header.lower()
        if header_lower.startswith("x-") or header_lower in ("received", "user-agent", "message-id"):
            findings.extend(
                _scan_raw_text(
                    rec,
                    value,
                    "email",
                    f"email_header/{header_lower.replace('-', '_')}",
                    Severity.INFO,
                    0.5,
                    category="suspicious_metadata_field",
                    extra_patterns=extra_patterns,
                )
            )
    if disposition:
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "read_receipt",
                "disposition_notification",
                f"Email requests read receipt to: {disposition}",
                disposition,
                "email",
                Severity.MEDIUM,
                0.7,
            )
        )
    for part in msg.walk():
        if part.get_content_type() == "text/html":
            body = part.get_payload(decode=True)
            if isinstance(body, bytes):
                html = body.decode("utf-8", errors="replace")
                for url in URL_RE.findall(html):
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
                                "email",
                                Severity.CRITICAL,
                                1.0,
                            )
                        )
                    elif _is_tracking_pixel(html, cleaned):
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "remote-refs",
                                "tracking_pixel",
                                "eml_beacon",
                                f"Email HTML tracking pixel: {cleaned}",
                                cleaned,
                                "email",
                                Severity.CRITICAL,
                                0.9,
                            )
                        )
                    else:
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "remote-refs",
                                "active_url",
                                "eml_img",
                                f"Email HTML external resource: {cleaned}",
                                cleaned,
                                "email",
                                Severity.HIGH,
                                0.7,
                            )
                        )
                for ftp in FTP_RE.findall(html):
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "active_url",
                            "eml_ftp",
                            f"Email HTML external FTP path: {ftp}",
                            ftp,
                            "email",
                            Severity.HIGH,
                            0.7,
                        )
                    )
                for unc in UNC_RE.findall(html):
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "active_url",
                            "unc_path",
                            f"Email HTML external UNC path: {unc}",
                            unc,
                            "email",
                            Severity.CRITICAL,
                            0.9,
                        )
                    )
                for file_uri in FILE_URI_RE.findall(html):
                    cleaned = file_uri.strip().strip("><\"'").rstrip(");,")
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "active_url",
                            "eml_file_uri",
                            f"Email HTML references file:// URI: {cleaned}",
                            cleaned,
                            "email",
                            Severity.HIGH,
                            0.85,
                        )
                    )
                for dns_uri in DNS_URI_RE.findall(html):
                    cleaned = dns_uri.strip().strip("><\"'").rstrip(");,")
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "active_url",
                            "eml_dns_uri",
                            f"Email HTML references dns:// URI: {cleaned}",
                            cleaned,
                            "email",
                            Severity.CRITICAL,
                            0.9,
                        )
                    )
                for office_uri in OFFICE_URI_RE.findall(html):
                    cleaned = office_uri.strip().strip("><\"'").rstrip(");,")
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "active_url",
                            "ms_office_uri",
                            f"Email HTML references handler URI: {cleaned}",
                            cleaned,
                            "email",
                            Severity.CRITICAL,
                            0.95,
                        )
                    )
    return findings


def c_image(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    from canary_scan.scanners import remote_refs as _pkg

    findings: list[Finding] = []
    if rec.extension.lower() == ".svg":
        from defusedxml import DefusedXmlException
        from defusedxml import ElementTree as DefusedET

        raw_svg = _read_text(rec.path)
        entity_findings = _scan_xml_entities(rec, raw_svg, subcategory_prefix="svg_") if raw_svg else []
        findings.extend(entity_findings)

        try:
            tree = DefusedET.parse(rec.path)
            root = tree.getroot()
            if root is not None:
                for elem in root.iter():
                    for attr_name, attr_val in elem.attrib.items():
                        if attr_name.endswith("href") or attr_name == "href":
                            if URL_RE.match(attr_val) or FTP_RE.match(attr_val) or UNC_RE.match(attr_val):
                                findings.append(
                                    Finding.from_file_record(
                                        rec,
                                        "remote-refs",
                                        "active_url",
                                        "svg_href",
                                        f"SVG external href: {attr_val}",
                                        attr_val,
                                        "xml",
                                        Severity.CRITICAL
                                        if "script" in elem.tag.lower() or UNC_RE.match(attr_val)
                                        else Severity.HIGH,
                                        0.8,
                                    )
                                )
                    if "script" in elem.tag.lower():
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "remote-refs",
                                "javascript",
                                "svg_script",
                                "SVG contains <script> element",
                                elem.tag,
                                "xml",
                                Severity.HIGH,
                                0.8,
                            )
                        )
        except DefusedXmlException as e:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "external_entity",
                    "svg_xxe",
                    f"SVG blocked by defusedxml ({type(e).__name__}): {e}",
                    f"{type(e).__name__}: {e}",
                    "defusedxml",
                    Severity.CRITICAL,
                    0.9,
                )
            )
        except Exception as e:
            logger.log(f"Stage remote-refs: SVG parse error on {rec.path}: {e}")
    else:
        result = _pkg.safe_subprocess(["exiftool", "-ee", "-b", "-j", "--", rec.path], logger=logger, timeout=60)
        if result.returncode == 0 and result.stdout.strip():
            try:
                data = json.loads(result.stdout)
                if isinstance(data, list) and data:
                    for key, val in data[0].items():
                        val_str = str(val)
                        findings.extend(
                            _scan_raw_text(
                                rec,
                                val_str,
                                "exiftool",
                                key.lower(),
                                Severity.MEDIUM,
                                0.6,
                                extra_patterns=extra_patterns,
                            )
                        )
            except json.JSONDecodeError:
                pass
    return findings


def c_csv(rec: FileRecord, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    delimiter = "\t" if rec.extension.lower() == ".tsv" else ","
    formula_re = re.compile(
        r"^[=+\-@]\s*(HYPERLINK|WEBSERVICE|IMPORTDATA|IMPORTXML|IMPORTHTML|IMPORTFEED|IMPORTRANGE|IMAGE|DDE)\b",
        re.IGNORECASE,
    )
    exec_re = re.compile(r"(?:cmd|powershell|msexcel)\|", re.IGNORECASE)
    try:
        p = Path(rec.path)
        if p.stat().st_size > 50 * 1024 * 1024:
            return findings
        with open(rec.path, encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.reader(f, delimiter=delimiter)
            for row in reader:
                for cell in row:
                    cell = cell.strip()
                    if cell and cell[0] in ("=", "+", "-", "@"):
                        if formula_re.match(cell) or exec_re.search(cell):
                            findings.append(
                                Finding.from_file_record(
                                    rec,
                                    "remote-refs",
                                    "formula_injection",
                                    "csv_formula",
                                    f"CSV cell contains formula injection: {cell[:100]}",
                                    cell[:200],
                                    "canary-scan",
                                    Severity.MEDIUM,
                                    0.8,
                                )
                            )
                            findings.extend(
                                _scan_raw_text(
                                    rec,
                                    cell,
                                    "canary-scan",
                                    "csv_formula_url",
                                    Severity.CRITICAL,
                                    0.9,
                                    extra_patterns=extra_patterns,
                                )
                            )
    except (OSError, csv.Error):
        pass
    return findings


def c_xml(rec: FileRecord) -> list[Finding]:
    from defusedxml import DefusedXmlException
    from defusedxml import ElementTree as DefusedET

    findings: list[Finding] = []
    defused_err: DefusedXmlException | None = None
    try:
        DefusedET.parse(rec.path)
    except DefusedXmlException as e:
        defused_err = e
    except Exception:
        pass

    raw = _read_text(rec.path)
    if raw:
        entity_findings = _scan_xml_entities(rec, raw)
        findings.extend(entity_findings)

        for m in re.finditer(r"document\s*\(\s*[\"']([^\"']+)[\"']", raw, re.IGNORECASE):
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "external_entity",
                    "xslt_document",
                    f"XSLT document() external ref: {m.group(1)}",
                    m.group(1),
                    "regex",
                    Severity.HIGH,
                    0.7,
                )
            )

    if defused_err is not None and not any(f.category == "external_entity" for f in findings):
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "external_entity",
                "xxe",
                f"XML blocked by defusedxml ({type(defused_err).__name__}): {defused_err}",
                f"{type(defused_err).__name__}: {defused_err}",
                "defusedxml",
                Severity.CRITICAL,
                0.9,
            )
        )
    return findings
