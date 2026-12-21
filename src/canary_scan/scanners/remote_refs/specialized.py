"""Specialized file-type scanners: fonts, DICOM, audio, video, iWork, and OneNote."""

from __future__ import annotations

import contextlib
import json
import zipfile
import zlib
from typing import Any

from canary_scan.lib.config import Severity
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.runners import RunLogger
from canary_scan.lib.type_detect import detect_specialized_subtype
from canary_scan.scanners.remote_refs.common import (
    _is_zip_symlink,
    _read_bytes,
    _read_zip_member_bounded,
    _scan_raw_text,
)

_DICOM_PII_TAGS = (
    "PatientName",
    "PatientID",
    "PatientBirthDate",
    "InstitutionName",
    "InstitutionAddress",
    "ReferringPhysicianName",
    "PerformingPhysicianName",
    "DeviceSerialNumber",
    "StationName",
)
_DICOM_UID_TAGS = ("SOPInstanceUID", "StudyInstanceUID", "SeriesInstanceUID")
_VIDEO_PII_TAGS = (
    "encoder",
    "location",
    "com.apple.quicktime.make",
    "com.apple.quicktime.model",
    "com.apple.quicktime.location.iso6709",
    "artist",
    "comment",
)
_AUDIO_UNIQUE_TAGS = ("UFID", "TXXX")
_AUDIO_PII_TAGS = ("COMM", "TPE1", "encoder", "encoded_by", "comment", "artist")


def c_specialized(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    """Dispatch Tier 3 specialized files to format-specific optional scanners."""
    subtype = detect_specialized_subtype(rec.path)
    match subtype:
        case "font":
            return _scan_font(rec, logger, extra_patterns=extra_patterns)
        case "dicom":
            return _scan_dicom(rec, logger, extra_patterns=extra_patterns)
        case "audio":
            return _scan_audio(rec, logger, extra_patterns=extra_patterns)
        case "video":
            return _scan_video(rec, logger, extra_patterns=extra_patterns)
        case "iwork":
            return _scan_iwork(rec, logger, extra_patterns=extra_patterns)
        case "onenote":
            return _scan_onenote(rec, logger, extra_patterns=extra_patterns)
        case _:
            return []


def _scan_font(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    font: Any = None
    try:
        from fontTools.ttLib import TTFont  # type: ignore[import-untyped]

        font = TTFont(rec.path, lazy=True)
        name_table = font.get("name")
        if name_table is None:
            return findings
        for record in name_table.names:
            try:
                val = str(record.toUnicode()).strip()
            except Exception:
                continue
            if not val:
                continue
            name_id = int(record.nameID)
            findings.extend(
                _scan_raw_text(
                    rec,
                    val,
                    "fonttools",
                    f"font_name_{name_id}",
                    Severity.MEDIUM,
                    0.7,
                    extra_patterns=extra_patterns,
                )
            )
            if name_id == 3:
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "metadata_unique",
                        "font_unique_id",
                        "Font contains unique identifier (nameID 3)",
                        val[:300],
                        "fonttools",
                        Severity.LOW,
                        0.7,
                    )
                )
            elif name_id in (0, 8, 9):
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "metadata_pii",
                        f"font_name_{name_id}",
                        f"Font name table contains attribution/copyright metadata (nameID {name_id})",
                        val[:300],
                        "fonttools",
                        Severity.LOW,
                        0.6,
                    )
                )
    except ImportError:
        logger.log(f"Stage remote-refs: fonttools not installed; skipping font scan for {rec.path}")
    except Exception as e:
        logger.log(f"Stage remote-refs: font scan error on {rec.path}: {e}")
    finally:
        if font is not None and hasattr(font, "close"):
            with contextlib.suppress(Exception):
                font.close()
    return findings


def _scan_dicom(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    try:
        import pydicom  # type: ignore[import-untyped]

        ds = pydicom.dcmread(rec.path, stop_before_pixels=True)
        for tag in _DICOM_PII_TAGS:
            val = getattr(ds, tag, None)
            if val:
                val_str = str(val).strip()
                if val_str:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "metadata_pii",
                            f"dicom_{tag.lower()}",
                            f"DICOM metadata contains PII/device tag {tag}",
                            val_str[:300],
                            "pydicom",
                            Severity.MEDIUM,
                            0.8,
                        )
                    )
        for tag in _DICOM_UID_TAGS:
            val = getattr(ds, tag, None)
            if val:
                val_str = str(val).strip()
                if val_str:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "remote-refs",
                            "metadata_unique",
                            f"dicom_{tag.lower()}",
                            f"DICOM metadata contains unique UID tag {tag}",
                            val_str[:300],
                            "pydicom",
                            Severity.MEDIUM,
                            0.7,
                        )
                    )
        for elem in ds:
            if elem.VR in ("LO", "LT", "SH", "ST", "UT", "UR", "PN"):
                val_str = str(elem.value).strip()
                if val_str:
                    findings.extend(
                        _scan_raw_text(
                            rec,
                            val_str,
                            "pydicom",
                            f"dicom_{elem.keyword.lower() or elem.tag}",
                            Severity.HIGH,
                            0.75,
                            extra_patterns=extra_patterns,
                        )
                    )
    except ImportError:
        logger.log(f"Stage remote-refs: pydicom not installed; skipping DICOM scan for {rec.path}")
    except Exception as e:
        logger.log(f"Stage remote-refs: DICOM scan error on {rec.path}: {e}")
    return findings


def _scan_audio(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    try:
        import mutagen  # type: ignore[import-untyped]

        audio = mutagen.File(rec.path)
        if audio is None or not getattr(audio, "tags", None):
            return findings
        for key, value in audio.tags.items():
            key_str = str(key)
            key_upper = key_str.upper()
            key_lower = key_str.lower()
            if key_upper.startswith("APIC") or key_lower == "covr":
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "embedded_object",
                        "audio_cover_art",
                        f"Audio file contains embedded cover art ({key_str})",
                        key_str,
                        "mutagen",
                        Severity.LOW,
                        0.6,
                    )
                )
                continue
            val_str = str(value).strip()
            if not val_str:
                continue
            findings.extend(
                _scan_raw_text(
                    rec,
                    val_str,
                    "mutagen",
                    f"audio_{key_lower}",
                    Severity.HIGH,
                    0.75,
                    extra_patterns=extra_patterns,
                )
            )
            if any(key_upper.startswith(t) for t in _AUDIO_UNIQUE_TAGS):
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "metadata_unique",
                        f"audio_{key_lower}",
                        f"Audio tag {key_str} may contain a unique identifier",
                        val_str[:300],
                        "mutagen",
                        Severity.MEDIUM,
                        0.7,
                    )
                )
            elif any(key_str.startswith(t) or key_lower == t.lower() for t in _AUDIO_PII_TAGS):
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "metadata_pii",
                        f"audio_{key_lower}",
                        f"Audio tag {key_str} contains potential PII/encoder metadata",
                        val_str[:300],
                        "mutagen",
                        Severity.LOW,
                        0.6,
                    )
                )
    except ImportError:
        logger.log(f"Stage remote-refs: mutagen not installed; skipping audio scan for {rec.path}")
    except Exception as e:
        logger.log(f"Stage remote-refs: audio scan error on {rec.path}: {e}")
    return findings


def _scan_video(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    from canary_scan.scanners import remote_refs as _pkg

    findings: list[Finding] = []
    result = _pkg.safe_subprocess(
        ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", "--", rec.path],
        logger=logger,
        timeout=30,
    )
    if result.returncode != 0 or not result.stdout.strip():
        return findings
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return findings

    tag_dicts: list[dict[str, Any]] = []
    fmt = payload.get("format")
    if isinstance(fmt, dict) and isinstance(fmt.get("tags"), dict):
        tag_dicts.append(fmt["tags"])
    for stream in payload.get("streams", []):
        if isinstance(stream, dict) and isinstance(stream.get("tags"), dict):
            tag_dicts.append(stream["tags"])

    for tags in tag_dicts:
        for k, v in tags.items():
            val_str = str(v).strip()
            if not val_str:
                continue
            k_lower = str(k).lower()
            findings.extend(
                _scan_raw_text(
                    rec,
                    val_str,
                    "ffprobe",
                    f"video_{k_lower}",
                    Severity.HIGH,
                    0.75,
                    extra_patterns=extra_patterns,
                )
            )
            if k_lower in _VIDEO_PII_TAGS:
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "metadata_pii",
                        f"video_{k_lower}",
                        f"Video container tag {k} contains potential PII/device metadata",
                        val_str[:300],
                        "ffprobe",
                        Severity.MEDIUM,
                        0.7,
                    )
                )
    return findings


def _scan_iwork(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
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
                            "iwork_encrypt",
                            "iWork archive member is encrypted / password-protected",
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
                    logger.log(f"Stage remote-refs: iWork member cap ({max_members}) exceeded on {rec.path}")
                    break
                if info.is_dir() or _is_zip_symlink(info):
                    continue
                name_lower = info.filename.lower()
                if not name_lower.endswith((".xml", ".plist", ".iwa")):
                    continue
                remaining = max_uncompressed - total_bytes
                if remaining <= 0:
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
                text = raw_data.decode("utf-8", errors="replace")
                findings.extend(
                    _scan_raw_text(
                        rec,
                        text,
                        "zipfile+regex",
                        f"iwork_{info.filename.split('/')[-1]}",
                        Severity.HIGH,
                        0.75,
                        extra_patterns=extra_patterns,
                    )
                )
    except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error) as e:
        logger.log(f"Stage remote-refs: iWork scan error on {rec.path}: {e}")
    return findings


def _scan_onenote(rec: FileRecord, logger: RunLogger, extra_patterns: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    # Optional pyOneNote structured parsing if installed
    try:
        from pyOneNote.OneDocument import OneDocment  # type: ignore[import-untyped]

        with open(rec.path, "rb") as fh:
            doc = OneDocment(fh)
        files = doc.get_files() if hasattr(doc, "get_files") else {}
        if files:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "embedded_object",
                    "onenote_embedded",
                    f"OneNote document contains {len(files)} embedded file(s)",
                    ", ".join(sorted(str(k) for k in list(files.keys())[:10])),
                    "pyOneNote",
                    Severity.HIGH,
                    0.8,
                )
            )
    except ImportError:
        pass
    except Exception as e:
        logger.log(f"Stage remote-refs: pyOneNote parse error on {rec.path}: {e}")

    # Bounded raw UTF-8 and UTF-16LE scan catches embedded hyperlinks even without pyOneNote
    raw = _read_bytes(rec.path)
    if raw:
        findings.extend(
            _scan_raw_text(
                rec,
                raw.decode("utf-8", errors="replace"),
                "onenote",
                "onenote_raw",
                Severity.HIGH,
                0.8,
                extra_patterns=extra_patterns,
            )
        )
        findings.extend(
            _scan_raw_text(
                rec,
                raw.decode("utf-16-le", errors="replace"),
                "onenote",
                "onenote_raw_utf16",
                Severity.HIGH,
                0.8,
                extra_patterns=extra_patterns,
            )
        )
    return findings
