"""Stage remote-refs: per-bucket routing package for active phone-home canaries."""

from __future__ import annotations

import shutil
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from canary_scan.lib.config import Bucket
from canary_scan.lib.io import write_jsonl
from canary_scan.lib.models import FileRecord, Finding, make_error_finding, make_info_finding
from canary_scan.lib.runners import RunLogger, safe_subprocess
from canary_scan.scanners.remote_refs.archives import (
    _extract_archive,
    _inspect_7z_archive,
    _is_zip,
    _list_archive_members,
    _safe_tar_members,
    _safe_zip_members,
    c_archive,
)
from canary_scan.scanners.remote_refs.common import (
    DNS_URI_RE,
    FILE_URI_RE,
    FTP_RE,
    MAX_ARCHIVE_MEMBERS,
    MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    MAX_OLE_STREAM_BYTES,
    MAX_ZIP_MEMBER_SIZE,
    MAX_ZLIB_DECOMPRESS_BYTES,
    OFFICE_URI_RE,
    TAR_EXTENSIONS,
    UNC_RE,
    URL_RE,
    XML_ENTITY_RE,
    XML_EXTERNAL_DTD_RE,
    _clean_url,
    _is_zip_symlink,
    _quick_mime,
    _read_bytes,
    _read_text,
    _read_zip_member_bounded,
    _scan_raw_text,
    _scan_xml_entities,
    load_canary_patterns,
)
from canary_scan.scanners.remote_refs.office import c_lnk, c_msg, c_odf, c_ole, c_ooxml, c_rtf
from canary_scan.scanners.remote_refs.pdf import PDFID_KEYWORDS, c_pdf
from canary_scan.scanners.remote_refs.specialized import c_specialized
from canary_scan.scanners.remote_refs.web import (
    _is_tracking_pixel,
    _tag_for_url,
    c_csv,
    c_email,
    c_html,
    c_image,
    c_xml,
)

__all__ = [
    "DNS_URI_RE",
    "FILE_URI_RE",
    "FTP_RE",
    "MAX_ARCHIVE_MEMBERS",
    "MAX_ARCHIVE_UNCOMPRESSED_BYTES",
    "MAX_OLE_STREAM_BYTES",
    "MAX_ZIP_MEMBER_SIZE",
    "MAX_ZLIB_DECOMPRESS_BYTES",
    "OFFICE_URI_RE",
    "PDFID_KEYWORDS",
    "TAR_EXTENSIONS",
    "UNC_RE",
    "URL_RE",
    "XML_ENTITY_RE",
    "XML_EXTERNAL_DTD_RE",
    "_clean_url",
    "_extract_archive",
    "_inspect_7z_archive",
    "_is_tracking_pixel",
    "_is_zip",
    "_is_zip_symlink",
    "_list_archive_members",
    "_process_remote_refs_record",
    "_quick_mime",
    "_read_bytes",
    "_read_text",
    "_read_zip_member_bounded",
    "_safe_tar_members",
    "_safe_zip_members",
    "_scan_raw_text",
    "_scan_xml_entities",
    "_tag_for_url",
    "c_archive",
    "c_csv",
    "c_email",
    "c_html",
    "c_image",
    "c_lnk",
    "c_msg",
    "c_odf",
    "c_ole",
    "c_ooxml",
    "c_pdf",
    "c_rtf",
    "c_specialized",
    "c_xml",
    "load_canary_patterns",
    "route",
    "run",
    "safe_subprocess",
]


def _process_remote_refs_record(
    rec: FileRecord,
    logger: RunLogger,
    max_archive_depth: int,
    enable_specialized: bool,
    extract_root: Path | None = None,
    extra_patterns: tuple[str, ...] = (),
) -> list[Finding]:
    bucket = Bucket(rec.bucket)
    try:
        return route(
            rec,
            bucket,
            logger,
            max_archive_depth,
            enable_specialized,
            depth=0,
            extract_root=extract_root,
            extra_patterns=extra_patterns,
        )
    except Exception as e:
        logger.log(f"Stage remote-refs: error on {rec.path}: {e}")
        return [make_error_finding(rec, "remote-refs", f"remote-refs stage error: {e}")]


def run(
    records: list[FileRecord],
    outdir: Path,
    logger: RunLogger,
    workers: int = 4,
    max_archive_depth: int = 3,
    enable_specialized: bool = False,
    keep_tmp: bool = False,
    canary_patterns: Path | None = None,
) -> list[Finding]:
    from rich.console import Console
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeRemainingColumn

    findings: list[Finding] = []
    extra_patterns = load_canary_patterns(canary_patterns)
    extract_root = outdir / "canary-scan-extract"
    extract_root.mkdir(parents=True, exist_ok=True)
    err_console = Console(stderr=True)

    try:
        with ProcessPoolExecutor(max_workers=workers) as executor:
            futures = [
                executor.submit(
                    _process_remote_refs_record,
                    rec,
                    logger,
                    max_archive_depth,
                    enable_specialized,
                    extract_root,
                    extra_patterns,
                )
                for rec in records
            ]
            with Progress(
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                MofNCompleteColumn(),
                TimeRemainingColumn(),
                transient=True,
                console=err_console,
            ) as progress:
                task = progress.add_task("Scanning remote references...", total=len(records))
                for future in futures:
                    try:
                        findings.extend(future.result())
                    except Exception as e:
                        logger.log(f"Stage remote-refs: future error: {e}")
                    progress.advance(task)
    finally:
        if not keep_tmp:
            shutil.rmtree(extract_root, ignore_errors=True)

    write_jsonl(findings, outdir / "canary-scan-remote-refs.json")
    logger.log(f"Stage remote-refs: {len(findings)} remote-reference findings")
    return findings


def route(
    rec: FileRecord,
    bucket: Bucket,
    logger: RunLogger,
    max_depth: int,
    enable_specialized: bool,
    depth: int,
    extract_root: Path | None = None,
    extra_patterns: tuple[str, ...] = (),
) -> list[Finding]:
    if depth > max_depth:
        return [make_info_finding(rec, "remote-refs", f"max archive depth {max_depth} exceeded, not recursing")]
    if rec.extension.lower() == ".lnk":
        return c_lnk(rec, logger, extra_patterns=extra_patterns)
    match bucket:
        case Bucket.PDF:
            return c_pdf(rec, logger, extra_patterns=extra_patterns)
        case Bucket.RTF:
            return c_rtf(rec, logger, extra_patterns=extra_patterns)
        case Bucket.OOXML:
            return c_ooxml(rec, logger, extra_patterns=extra_patterns)
        case Bucket.ODF:
            return c_odf(rec, logger, extra_patterns=extra_patterns)
        case Bucket.OLE:
            return c_ole(rec, logger, extra_patterns=extra_patterns)
        case Bucket.HTML:
            return c_html(rec, logger, extra_patterns=extra_patterns)
        case Bucket.EMAIL:
            return c_email(rec, logger, extra_patterns=extra_patterns)
        case Bucket.IMAGE:
            return c_image(rec, logger, extra_patterns=extra_patterns)
        case Bucket.CSV:
            return c_csv(rec, extra_patterns=extra_patterns)
        case Bucket.XML:
            return c_xml(rec)
        case Bucket.ARCHIVE:
            return c_archive(
                rec,
                logger,
                max_depth,
                enable_specialized,
                depth,
                extract_root,
                extra_patterns=extra_patterns,
            )
        case Bucket.SPECIALIZED:
            return c_specialized(rec, logger, extra_patterns=extra_patterns)
        case _:
            return []
