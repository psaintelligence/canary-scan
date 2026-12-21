"""Stage embedded: embedded object extraction — pdfimages, rtfobj, unzip OOXML parts, oleobj."""

from __future__ import annotations

import hashlib
import shutil
import stat
import zipfile
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from canary_scan.lib.config import Bucket, Severity
from canary_scan.lib.io import write_jsonl
from canary_scan.lib.models import FileRecord, Finding, make_error_finding
from canary_scan.lib.runners import RunLogger, resolve_tool_cmd, safe_subprocess

MAX_ARCHIVE_MEMBERS = 1000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_ZIP_MEMBER_SIZE = 20 * 1024 * 1024


def _file_extract_subdir(extract_dir: Path, rec: FileRecord) -> Path:
    path_hash = hashlib.sha256(rec.path.encode("utf-8", errors="replace")).hexdigest()[:12]
    sha_prefix = (rec.sha256 or "nosha")[:12]
    return extract_dir / f"{sha_prefix}-{path_hash}"


def _read_zip_member_bounded(z: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes | None:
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


def _process_embedded_record(rec: FileRecord, extract_dir: Path, logger: RunLogger) -> list[Finding]:
    bucket = Bucket(rec.bucket)
    try:
        return route(rec, bucket, extract_dir, logger)
    except Exception as e:
        logger.log(f"Stage embedded: error on {rec.path}: {e}")
        return [make_error_finding(rec, "embedded", f"embedded stage error: {e}")]


def run(
    records: list[FileRecord],
    outdir: Path,
    logger: RunLogger,
    workers: int = 4,
    keep_tmp: bool = False,
) -> list[Finding]:
    from rich.console import Console
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeRemainingColumn

    findings: list[Finding] = []
    extract_dir = outdir / "canary-scan-embedded"
    extract_dir.mkdir(parents=True, exist_ok=True)
    err_console = Console(stderr=True)

    try:
        with ProcessPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(_process_embedded_record, rec, extract_dir, logger) for rec in records]
            with Progress(
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                MofNCompleteColumn(),
                TimeRemainingColumn(),
                transient=True,
                console=err_console,
            ) as progress:
                task = progress.add_task("Extracting embedded objects...", total=len(records))
                for future in futures:
                    try:
                        findings.extend(future.result())
                    except Exception as e:
                        logger.log(f"Stage embedded: future error: {e}")
                    progress.advance(task)
    finally:
        if not keep_tmp:
            shutil.rmtree(extract_dir, ignore_errors=True)

    write_jsonl(findings, outdir / "canary-scan-embedded.json")
    logger.log(f"Stage embedded: {len(findings)} embedded-object findings")
    return findings


def route(rec: FileRecord, bucket: Bucket, extract_dir: Path, logger: RunLogger) -> list[Finding]:
    match bucket:
        case Bucket.PDF:
            return d_pdf(rec, extract_dir, logger)
        case Bucket.RTF:
            return d_rtf(rec, extract_dir, logger)
        case Bucket.OOXML:
            return d_ooxml(rec, extract_dir, logger)
        case Bucket.OLE:
            return d_ole(rec, extract_dir, logger)
        case _:
            return []


def d_pdf(rec: FileRecord, extract_dir: Path, logger: RunLogger) -> list[Finding]:
    findings: list[Finding] = []
    result = safe_subprocess(
        ["pdfimages", "-list", "--", rec.path],
        logger=logger,
        timeout=60,
    )
    if result.returncode == 0 and result.stdout.strip():
        lines = result.stdout.strip().splitlines()
        # pdfimages -list always emits 2 header lines even when a PDF contains 0 images.
        if len(lines) > 2:
            file_extract_dir = _file_extract_subdir(extract_dir, rec)
            file_extract_dir.mkdir(parents=True, exist_ok=True)
            result2 = safe_subprocess(
                ["pdfimages", "-all", "--", rec.path, str(file_extract_dir / "img")],
                logger=logger,
                timeout=120,
            )
            if result2.returncode == 0:
                count = len(list(file_extract_dir.glob("img*")))
                if count:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "embedded",
                            "embedded_object",
                            "pdf_image",
                            f"PDF contains {count} embedded images (extracted)",
                            f"{count} images in {file_extract_dir}",
                            "pdfimages",
                            Severity.LOW,
                            0.5,
                            extras={"count": count},
                        )
                    )
    return findings


def d_rtf(rec: FileRecord, extract_dir: Path, logger: RunLogger) -> list[Finding]:
    findings: list[Finding] = []
    file_extract_dir = _file_extract_subdir(extract_dir, rec)
    file_extract_dir.mkdir(parents=True, exist_ok=True)
    result = safe_subprocess(
        [*resolve_tool_cmd("rtfobj"), "-d", str(file_extract_dir), "--", rec.path],
        logger=logger,
        timeout=60,
    )
    if result.returncode == 0 and ("OLE" in result.stdout or "object" in result.stdout.lower()):
        findings.append(
            Finding.from_file_record(
                rec,
                "embedded",
                "embedded_object",
                "rtf_ole",
                "RTF OLE objects extracted",
                result.stdout[:1000],
                "rtfobj",
                Severity.HIGH,
                0.7,
            )
        )
    return findings


def d_ooxml(rec: FileRecord, extract_dir: Path, logger: RunLogger) -> list[Finding]:
    findings: list[Finding] = []
    file_extract_dir = _file_extract_subdir(extract_dir, rec)
    file_extract_dir.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(rec.path) as z:
            total_bytes = 0
            member_count = 0
            for info in z.infolist():
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    logger.log(f"Stage embedded: OOXML member cap ({MAX_ARCHIVE_MEMBERS}) exceeded for {rec.path}")
                    break
                if info.is_dir() or stat.S_ISLNK(info.external_attr >> 16):
                    continue
                if info.flag_bits & 0x1:
                    logger.log(f"Stage embedded: skipping encrypted OOXML member {info.filename} in {rec.path}")
                    continue
                name = info.filename
                if any(k in name.lower() for k in ("oleobject", "activex", "embeddings", "vbaproject", "embed")):
                    remaining = MAX_ARCHIVE_UNCOMPRESSED_BYTES - total_bytes
                    if remaining <= 0:
                        logger.log(
                            f"Stage embedded: OOXML total size cap ({MAX_ARCHIVE_UNCOMPRESSED_BYTES}) exceeded for {rec.path}"
                        )
                        break
                    limit = min(MAX_ZIP_MEMBER_SIZE, remaining)
                    if info.file_size > limit:
                        logger.log(f"Stage embedded: skipping oversized OOXML member {name} in {rec.path}")
                        continue
                    try:
                        data = _read_zip_member_bounded(z, info, limit)
                    except (RuntimeError, zipfile.BadZipFile, zlib.error, OSError) as e:
                        logger.log(f"Stage embedded: failed reading OOXML member {name} in {rec.path}: {e}")
                        continue
                    if data is None:
                        logger.log(f"Stage embedded: skipping oversized OOXML member {name} in {rec.path}")
                        continue
                    total_bytes += len(data)
                    safe_name = name.replace("/", "_").replace("\\", "_").replace("..", "_")
                    target = (file_extract_dir / safe_name).resolve()
                    if file_extract_dir.resolve() not in target.parents:
                        continue
                    target.write_bytes(data)
                    sha = hashlib.sha256(data).hexdigest()
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "embedded",
                            "embedded_object",
                            name.split("/")[-1],
                            f"OOXML embedded object extracted: {name}",
                            f"{name} (sha256={sha[:16]}, {len(data)} bytes)",
                            "zipfile",
                            Severity.HIGH,
                            0.7,
                            extras={"extracted_path": str(target), "sha256": sha, "size": len(data)},
                        )
                    )
    except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error) as e:
        logger.log(f"Error extracting OOXML embedded objects from {rec.path}: {e}")
    return findings


def d_ole(rec: FileRecord, extract_dir: Path, logger: RunLogger) -> list[Finding]:
    findings: list[Finding] = []
    file_extract_dir = _file_extract_subdir(extract_dir, rec)
    file_extract_dir.mkdir(parents=True, exist_ok=True)
    result = safe_subprocess(
        [*resolve_tool_cmd("oleobj"), "-d", str(file_extract_dir), "--", rec.path],
        logger=logger,
        timeout=60,
    )
    if result.returncode == 0 and "embedded" in result.stdout.lower():
        findings.append(
            Finding.from_file_record(
                rec,
                "embedded",
                "embedded_object",
                "ole_stream",
                "OLE embedded streams extracted",
                result.stdout[:1000],
                "oleobj",
                Severity.HIGH,
                0.7,
            )
        )
    return findings
