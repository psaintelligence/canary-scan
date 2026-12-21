"""Office, RTF, ODF, OLE, Outlook MSG, and Windows LNK remote-reference scanners."""

from __future__ import annotations

import contextlib
import re
import zipfile
import zlib

from canary_scan.lib.config import Severity
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.pdf_inspect import inspect_rtf_objects
from canary_scan.lib.runners import RunLogger, resolve_tool_cmd
from canary_scan.scanners.remote_refs.common import (
    _is_zip_symlink,
    _read_bytes,
    _read_text,
    _read_zip_member_bounded,
    _scan_raw_text,
)


def c_rtf(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    from canary_scan.scanners import remote_refs as _pkg

    findings: list[Finding] = []
    result = _pkg.safe_subprocess([*resolve_tool_cmd("rtfobj"), "--", rec.path], logger=logger, timeout=60)
    if result.returncode == 0 and ("objdata" in result.stdout.lower() or "OLE" in result.stdout):
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "embedded_object",
                "objdata",
                "RTF contains OLE object (objdata)",
                result.stdout[:1000],
                "rtfobj",
                Severity.HIGH,
                0.7,
            )
        )

    # In-process rtfdump inspection catches obfuscated hex OLE payloads missed by rtfobj
    raw_bytes = _read_bytes(rec.path)
    if raw_bytes:
        rtf_items = inspect_rtf_objects(raw_bytes)
        if rtf_items:
            summary = f"{len(rtf_items)} embedded OLE item(s) detected by rtfdump"
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "embedded_object",
                    "rtfdump_ole",
                    summary,
                    str(rtf_items[0])[:500],
                    "rtfdump",
                    Severity.HIGH,
                    0.75,
                )
            )

    raw = _read_text(rec.path)
    if raw:
        findings.extend(
            _scan_raw_text(rec, raw, "regex", "hyperlink", Severity.CRITICAL, 0.8, extra_patterns=extra_patterns)
        )
        if "\\objhtml" in raw or "\\objupdate" in raw:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "embedded_object",
                    "objhtml",
                    "RTF contains auto-update OLE object",
                    "\\objhtml/\\objupdate",
                    "regex",
                    Severity.CRITICAL,
                    0.9,
                )
            )
    return findings


def c_ooxml(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    from canary_scan.scanners import remote_refs as _pkg

    max_members = _pkg.MAX_ARCHIVE_MEMBERS
    max_uncompressed = _pkg.MAX_ARCHIVE_UNCOMPRESSED_BYTES
    max_member_size = _pkg.MAX_ZIP_MEMBER_SIZE

    findings: list[Finding] = []
    dde_re = re.compile(r"\b(DDE|DDEAUTO)\b", re.IGNORECASE)
    try:
        with zipfile.ZipFile(rec.path) as z:
            infolist = z.infolist()
            for info in infolist:
                if info.flag_bits & 0x1:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "encrypted_file",
                            "zip_encrypt",
                            "OOXML/ZIP archive member is encrypted / password-protected",
                            info.filename,
                            "zipfile",
                            Severity.MEDIUM,
                            0.9,
                        )
                    )
                    return findings

            total_bytes = 0
            member_count = 0
            for info in infolist:
                member_count += 1
                if member_count > max_members:
                    logger.log(f"Stage remote-refs: OOXML member cap ({max_members}) exceeded on {rec.path}")
                    break
                if info.is_dir() or _is_zip_symlink(info):
                    continue

                name = info.filename
                name_lower = name.lower()

                if "printersettings" in name_lower:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "suspicious_metadata_field",
                            "ooxml_printer_settings",
                            f"OOXML contains embedded printer settings: {name}",
                            name,
                            "zipfile",
                            Severity.INFO,
                            0.6,
                        )
                    )

                if "oleobject" in name_lower or "activex" in name_lower or "embeddings" in name_lower:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "embedded_object",
                            name.split("/")[-1],
                            f"OOXML contains embedded object: {name}",
                            name,
                            "zipfile",
                            Severity.HIGH,
                            0.7,
                        )
                    )

                if "vbaproject" in name_lower:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "javascript",
                            "vba",
                            f"OOXML contains VBA project: {name}",
                            name,
                            "zipfile",
                            Severity.HIGH,
                            0.8,
                        )
                    )

                remaining = max_uncompressed - total_bytes
                if remaining <= 0:
                    logger.log(f"Stage remote-refs: OOXML uncompressed cap ({max_uncompressed}) exceeded on {rec.path}")
                    break
                limit = min(max_member_size, remaining)
                if info.file_size > limit:
                    continue

                try:
                    raw_data = _read_zip_member_bounded(z, info, limit)
                except Exception:
                    continue
                if raw_data is None:
                    continue
                total_bytes += len(raw_data)

                data = raw_data.decode("utf-8", errors="replace")

                if name_lower.endswith("core.xml"):
                    for creator in re.findall(r"<dc:creator>([^<]+)</dc:creator>", data):
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "remote-refs",
                                "metadata_pii",
                                "ooxml_creator",
                                f"OOXML metadata contains creator name: {creator}",
                                creator,
                                "zipfile+regex",
                                Severity.LOW,
                                0.8,
                            )
                        )
                    for modifier in re.findall(r"<cp:lastModifiedBy>([^<]+)</cp:lastModifiedBy>", data):
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "remote-refs",
                                "metadata_pii",
                                "ooxml_last_modifier",
                                f"OOXML metadata contains last modifier: {modifier}",
                                modifier,
                                "zipfile+regex",
                                Severity.LOW,
                                0.8,
                            )
                        )
                    for printed in re.findall(r"<cp:lastPrinted>([^<]+)</cp:lastPrinted>", data):
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "remote-refs",
                                "metadata_pii",
                                "ooxml_last_printed",
                                f"OOXML metadata contains last printed timestamp: {printed}",
                                printed,
                                "zipfile+regex",
                                Severity.LOW,
                                0.8,
                            )
                        )

                dde_match = dde_re.search(data)
                if dde_match is not None:
                    context = data[max(0, dde_match.start() - 100) : min(len(data), dde_match.end() + 100)]
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "javascript",
                            "dde_link",
                            f"OOXML part {name} contains DDE / DDEAUTO link",
                            context.strip(),
                            "zipfile+regex",
                            Severity.CRITICAL,
                            0.9,
                        )
                    )

                if name_lower.endswith(".rels") and 'TargetMode="External"' in data:
                    findings.extend(
                        _scan_raw_text(
                            rec,
                            data,
                            "zipfile+regex",
                            "external_rel",
                            Severity.CRITICAL,
                            0.9,
                            extra_patterns=extra_patterns,
                        )
                    )
                elif any(p in name_lower for p in ("header", "footer", "document.xml", "[content_types].xml")):
                    findings.extend(
                        _scan_raw_text(
                            rec,
                            data,
                            "zipfile+regex",
                            name.split("/")[-1],
                            Severity.HIGH,
                            0.8,
                            extra_patterns=extra_patterns,
                        )
                    )
                elif "customxml" in name_lower:
                    findings.extend(
                        _scan_raw_text(
                            rec,
                            data,
                            "zipfile+regex",
                            "customxml",
                            Severity.MEDIUM,
                            0.6,
                            extra_patterns=extra_patterns,
                        )
                    )
                else:
                    findings.extend(
                        _scan_raw_text(
                            rec,
                            data,
                            "zipfile+regex",
                            f"zip_member_{name.split('/')[-1]}",
                            Severity.HIGH,
                            0.7,
                            extra_patterns=extra_patterns,
                        )
                    )

    except Exception as e:
        err_msg = str(e).lower()
        if "encrypted" in err_msg or "password" in err_msg:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "encrypted_file",
                    "zip_encrypt_error",
                    f"OOXML/ZIP parsing failed due to encryption: {e}",
                    str(e),
                    "zipfile",
                    Severity.MEDIUM,
                    0.9,
                )
            )
            return findings
        logger.log(f"Stage remote-refs: ZIP error on {rec.path}: {e}")
    return findings


def c_odf(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    from canary_scan.scanners import remote_refs as _pkg

    max_members = _pkg.MAX_ARCHIVE_MEMBERS
    max_uncompressed = _pkg.MAX_ARCHIVE_UNCOMPRESSED_BYTES
    max_member_size = _pkg.MAX_ZIP_MEMBER_SIZE

    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(rec.path) as z:
            infolist = z.infolist()
            for info in infolist:
                if info.flag_bits & 0x1:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "encrypted_file",
                            "odf_encrypt",
                            "ODF archive member is encrypted / password-protected",
                            info.filename,
                            "zipfile",
                            Severity.MEDIUM,
                            0.9,
                        )
                    )
                    return findings

            total_bytes = 0
            member_count = 0
            for info in infolist:
                member_count += 1
                if member_count > max_members:
                    logger.log(f"Stage remote-refs: ODF member cap ({max_members}) exceeded on {rec.path}")
                    break
                if info.is_dir() or _is_zip_symlink(info):
                    continue
                name = info.filename
                name_lower = name.lower().replace("\\", "/")
                if (
                    name_lower.startswith(("basic/", "scripts/"))
                    or "/basic/" in name_lower
                    or "/scripts/" in name_lower
                ):
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "javascript",
                            "odf_macro",
                            f"ODF contains embedded macro/script member: {name}",
                            name,
                            "zipfile",
                            Severity.HIGH,
                            0.8,
                        )
                    )
                if not name_lower.endswith(".xml"):
                    continue
                if name_lower not in ("content.xml", "styles.xml", "meta.xml"):
                    continue
                remaining = max_uncompressed - total_bytes
                if remaining <= 0:
                    logger.log(f"Stage remote-refs: ODF uncompressed cap ({max_uncompressed}) exceeded on {rec.path}")
                    break
                limit = min(max_member_size, remaining)
                if info.file_size > limit:
                    continue
                try:
                    raw_data = _read_zip_member_bounded(z, info, limit)
                except (RuntimeError, zipfile.BadZipFile, zlib.error, OSError):
                    continue
                if raw_data is None:
                    continue
                total_bytes += len(raw_data)
                data = raw_data.decode("utf-8", errors="replace")
                findings.extend(
                    _scan_raw_text(
                        rec,
                        data,
                        "zipfile+regex",
                        name,
                        Severity.MEDIUM if name_lower == "meta.xml" else Severity.CRITICAL,
                        0.8,
                        extra_patterns=extra_patterns,
                    )
                )
    except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error) as e:
        logger.log(f"Error parsing ODF file {rec.path}: {e}")
    return findings


def c_ole(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    from canary_scan.scanners import remote_refs as _pkg

    max_uncompressed = _pkg.MAX_ARCHIVE_UNCOMPRESSED_BYTES
    max_ole_stream = _pkg.MAX_OLE_STREAM_BYTES

    findings: list[Finding] = []
    result = _pkg.safe_subprocess([*resolve_tool_cmd("olevba"), "--", rec.path], logger=logger, timeout=60)
    if result.returncode == 0 and "VBA" in result.stdout:
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "javascript",
                "vba",
                "OLE file contains VBA macros",
                result.stdout[:1000],
                "olevba",
                Severity.HIGH,
                0.7,
            )
        )
        findings.extend(
            _scan_raw_text(
                rec, result.stdout, "olevba", "vba_url", Severity.CRITICAL, 0.9, extra_patterns=extra_patterns
            )
        )

        # Check for system environment gathering keywords/APIs
        env_pattern = re.compile(r"\b(Environ|ComputerName|UserName|RegRead|WScript\.Network)\b", re.IGNORECASE)
        matches = env_pattern.findall(result.stdout)
        if matches:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "javascript",
                    "macro_fingerprint",
                    f"VBA macro gathers environment information: {', '.join(set(matches))}",
                    result.stdout[:2000],
                    "olevba",
                    Severity.HIGH,
                    0.8,
                )
            )
    result = _pkg.safe_subprocess([*resolve_tool_cmd("oleobj"), "--", rec.path], logger=logger, timeout=60)
    if result.returncode == 0 and "embedded" in result.stdout.lower():
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "embedded_object",
                "ole_embedded",
                "OLE file contains embedded objects",
                result.stdout[:1000],
                "oleobj",
                Severity.HIGH,
                0.7,
            )
        )
    raw = _read_bytes(rec.path)
    if raw:
        findings.extend(
            _scan_raw_text(
                rec,
                raw.decode("utf-8", errors="replace"),
                "strings",
                "hyperlink",
                Severity.CRITICAL,
                0.8,
                extra_patterns=extra_patterns,
            )
        )

    # OLE stream scanning via olefile
    try:
        import olefile

        if olefile.isOleFile(rec.path):
            with olefile.OleFileIO(rec.path) as ole:
                total_ole_bytes = 0
                for stream_name in ole.listdir():
                    remaining = max_uncompressed - total_ole_bytes
                    if remaining <= 0:
                        logger.log(
                            f"Stage remote-refs: OLE total stream cap ({max_uncompressed}) exceeded on {rec.path}"
                        )
                        break
                    stream_limit = min(max_ole_stream, remaining)
                    try:
                        data = ole.openstream(stream_name).read(stream_limit + 1)
                        if len(data) > stream_limit:
                            logger.log(
                                f"Stage remote-refs: OLE stream {'/'.join(stream_name)} exceeded {stream_limit} bytes cap on {rec.path}"
                            )
                            data = data[:stream_limit]
                        total_ole_bytes += len(data)
                        text_u8 = data.decode("utf-8", errors="replace")
                        findings.extend(
                            _scan_raw_text(
                                rec,
                                text_u8,
                                "olefile",
                                f"ole_stream/{'/'.join(stream_name)}",
                                Severity.CRITICAL,
                                0.8,
                                extra_patterns=extra_patterns,
                            )
                        )
                        text_u16 = data.decode("utf-16", errors="replace")
                        findings.extend(
                            _scan_raw_text(
                                rec,
                                text_u16,
                                "olefile",
                                f"ole_stream/{'/'.join(stream_name)}",
                                Severity.CRITICAL,
                                0.8,
                                extra_patterns=extra_patterns,
                            )
                        )
                    except Exception:
                        pass
    except Exception as e:
        logger.log(f"OLE stream parsing error on {rec.path}: {e}")

    if rec.path.lower().endswith(".msg"):
        findings.extend(c_msg(rec, logger, extra_patterns=extra_patterns))
    return findings


def c_msg(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    msg = None
    try:
        import extract_msg

        msg = extract_msg.Message(rec.path)
        if msg.htmlBody:
            body = msg.htmlBody
            html = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
            findings.extend(
                _scan_raw_text(
                    rec,
                    html,
                    "extract_msg",
                    "msg_html_url",
                    Severity.CRITICAL,
                    0.9,
                    category="tracking_pixel",
                    extra_patterns=extra_patterns,
                )
            )

        if hasattr(msg, "headerDict") and msg.headerDict:
            for header, values in msg.headerDict.items():
                header_lower = header.lower()
                if header_lower.startswith("x-") or header_lower in ("received", "user-agent", "message-id"):
                    val_list = values if isinstance(values, list) else [values]
                    for val in val_list:
                        findings.extend(
                            _scan_raw_text(
                                rec,
                                str(val),
                                "extract_msg",
                                f"email_header/{header_lower.replace('-', '_')}",
                                Severity.INFO,
                                0.5,
                                category="suspicious_metadata_field",
                                extra_patterns=extra_patterns,
                            )
                        )
    except Exception as e:
        logger.log(f"Error parsing MSG file {rec.path}: {e}")
    finally:
        if msg is not None and hasattr(msg, "close"):
            with contextlib.suppress(Exception):
                msg.close()
    return findings


def c_lnk(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    lnk = None
    try:
        import pylnk

        lnk = pylnk.open(rec.path)

        local_path = getattr(lnk, "local_path", None)
        if local_path:
            findings.extend(
                _scan_raw_text(
                    rec, local_path, "pylnk", "lnk_local_path", Severity.HIGH, 0.8, extra_patterns=extra_patterns
                )
            )

        network_path = getattr(lnk, "network_path", None)
        if network_path:
            findings.extend(
                _scan_raw_text(
                    rec,
                    network_path,
                    "pylnk",
                    "lnk_network_path",
                    Severity.CRITICAL,
                    0.9,
                    extra_patterns=extra_patterns,
                )
            )

        target_path = getattr(lnk, "path", None)
        if target_path:
            findings.extend(
                _scan_raw_text(rec, target_path, "pylnk", "lnk_path", Severity.HIGH, 0.8, extra_patterns=extra_patterns)
            )

    except Exception as e:
        logger.log(f"Error parsing .lnk file {rec.path}: {e}")
    finally:
        if lnk is not None and hasattr(lnk, "close"):
            with contextlib.suppress(Exception):
                lnk.close()
    return findings
