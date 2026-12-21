"""Stage metadata: metadata extraction via exiftool."""

from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from canary_scan.lib.config import METADATA_CACHE_FILE, Bucket, Severity
from canary_scan.lib.io import write_jsonl
from canary_scan.lib.models import FileRecord, Finding, make_error_finding
from canary_scan.lib.pdf_inspect import extract_pdf_form_fields
from canary_scan.lib.runners import RunLogger, safe_subprocess

PII_FIELDS = {
    "Author",
    "Creator",
    "LastModifiedBy",
    "Title",
    "Subject",
    "Description",
    "Comment",
    "Keywords",
    "Company",
    "Manager",
    "GPSPosition",
    "GPSLatitude",
    "GPSLongitude",
    "OwnerName",
    "CameraModelName",
    "SerialNumber",
    "InternalSerialNumber",
    "LensSerialNumber",
    "Artist",
    "Copyright",
}

SUSPICIOUS_FIELDS = {
    "DocumentID",
    "InstanceID",
    "OriginalDocumentID",
    "DerivedFromDocumentID",
    "VersionID",
    "Revision",
    "DocumentGuid",
    "DocId",
    "GUID",
    "Uuid",
}

URL_PATTERN_FIELDS = {"CreatorTool", "Producer", "Software", "Formatter"}

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
FTP_RE = re.compile(r"ftp://[^\s\"'<>]+", re.IGNORECASE)
UNC_RE = re.compile(r"\\\\[\w.-]+\\[\w.-]+")


def _process_record(rec: FileRecord, logger: RunLogger) -> tuple[str, dict | None, list[Finding]]:
    try:
        findings: list[Finding] = []
        result = safe_subprocess(
            ["exiftool", "-a", "-G", "-j", "-n", "--", rec.path],
            logger=logger,
            timeout=60,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return rec.path, None, []
        try:
            data = json.loads(result.stdout)
            if isinstance(data, list) and data:
                fields = data[0]
            else:
                return rec.path, None, []
        except json.JSONDecodeError:
            return rec.path, None, []

        if rec.bucket == Bucket.PDF:
            form_fields = extract_pdf_form_fields(rec.path)
            for field_info in form_fields:
                for name, key in (("name", "t"), ("tooltip", "tu"), ("value", "v")):
                    txt = field_info.get(key)
                    if not txt:
                        continue
                    for url in URL_RE.findall(txt):
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                stage="metadata",
                                category="active_url",
                                subcategory=f"pdf_form_{name}",
                                finding=f"PDF Form field {name} contains remote URL: {url}",
                                evidence=url,
                                tool="pdf-parser",
                                severity=Severity.CRITICAL,
                                confidence=0.95,
                            )
                        )
                    for ftp in FTP_RE.findall(txt):
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                stage="metadata",
                                category="active_url",
                                subcategory=f"pdf_form_{name}_ftp",
                                finding=f"PDF Form field {name} contains remote FTP: {ftp}",
                                evidence=ftp,
                                tool="pdf-parser",
                                severity=Severity.CRITICAL,
                                confidence=0.95,
                            )
                        )
                    for unc in UNC_RE.findall(txt):
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                stage="metadata",
                                category="active_url",
                                subcategory=f"pdf_form_{name}_unc",
                                finding=f"PDF Form field {name} contains remote UNC: {unc}",
                                evidence=unc,
                                tool="pdf-parser",
                                severity=Severity.CRITICAL,
                                confidence=0.95,
                            )
                        )

            if form_fields:
                fields["FormFields"] = form_fields
                findings.append(
                    Finding.from_file_record(
                        rec,
                        stage="metadata",
                        category="form_field",
                        subcategory="pdf_form",
                        finding=f"PDF contains {len(form_fields)} interactive form fields",
                        evidence=f"FormFields count: {len(form_fields)}",
                        tool="pdf-parser",
                        severity=Severity.MEDIUM,
                        confidence=0.8,
                    )
                )

        for key, value in fields.items():
            base_key = key.split(":", 1)[-1]
            if base_key in PII_FIELDS:
                findings.append(
                    Finding.from_file_record(
                        rec,
                        stage="metadata",
                        category="metadata_pii",
                        subcategory=base_key.lower(),
                        finding=f"Metadata field {key} contains potential PII",
                        evidence=str(value)[:500],
                        tool="exiftool",
                        severity=Severity.MEDIUM,
                        confidence=0.6,
                    )
                )
            if base_key in SUSPICIOUS_FIELDS:
                findings.append(
                    Finding.from_file_record(
                        rec,
                        stage="metadata",
                        category="metadata_unique",
                        subcategory=base_key.lower(),
                        finding=f"Metadata field {key} may contain a per-recipient unique identifier",
                        evidence=str(value)[:500],
                        tool="exiftool",
                        severity=Severity.MEDIUM,
                        confidence=0.7,
                    )
                )
            if key == "SourceFile" or key == "FormFields" or key.startswith("File:"):
                continue
            val_raw = str(value)
            sev_url = Severity.HIGH if base_key in URL_PATTERN_FIELDS else Severity.MEDIUM
            for url in URL_RE.findall(val_raw):
                cleaned = url.strip().rstrip(").,;\"'")
                if cleaned:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            stage="metadata",
                            category="active_url",
                            subcategory=base_key.lower(),
                            finding=f"Metadata field {key} contains a URL",
                            evidence=cleaned,
                            tool="exiftool",
                            severity=sev_url,
                            confidence=0.7,
                        )
                    )
            for ftp in FTP_RE.findall(val_raw):
                cleaned = ftp.strip().rstrip(").,;\"'")
                if cleaned:
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            stage="metadata",
                            category="active_url",
                            subcategory=base_key.lower(),
                            finding=f"Metadata field {key} contains an FTP URL",
                            evidence=cleaned,
                            tool="exiftool",
                            severity=sev_url,
                            confidence=0.7,
                        )
                    )
            for unc in UNC_RE.findall(val_raw):
                findings.append(
                    Finding.from_file_record(
                        rec,
                        stage="metadata",
                        category="active_url",
                        subcategory=base_key.lower(),
                        finding=f"Metadata field {key} contains a UNC path",
                        evidence=unc,
                        tool="exiftool",
                        severity=Severity.HIGH,
                        confidence=0.9,
                    )
                )
        return rec.path, fields, findings
    except Exception as e:
        logger.log(f"Stage metadata: error on {rec.path}: {e}")
        return rec.path, None, [make_error_finding(rec, "metadata", f"metadata stage error: {e}")]


def _save_metadata_cache(metadata_map: dict[str, dict], outdir: Path) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    cache_path = outdir / METADATA_CACHE_FILE
    fd, tmp_name = tempfile.mkstemp(dir=outdir, prefix=".canary-scan-meta-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(metadata_map, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, cache_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def run(
    records: list[FileRecord],
    outdir: Path,
    logger: RunLogger,
    workers: int = 4,
) -> tuple[dict[str, dict], list[Finding]]:
    from rich.console import Console
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeRemainingColumn

    findings: list[Finding] = []
    metadata_map: dict[str, dict] = {}
    err_console = Console(stderr=True)

    with ProcessPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_process_record, rec, logger) for rec in records]
        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeRemainingColumn(),
            transient=True,
            console=err_console,
        ) as progress:
            task = progress.add_task("Extracting metadata...", total=len(records))
            for future in futures:
                try:
                    path, fields, rec_findings = future.result()
                    if fields is not None:
                        metadata_map[path] = fields
                    findings.extend(rec_findings)
                except Exception as e:
                    logger.log(f"Stage metadata: future error: {e}")
                progress.advance(task)

    write_jsonl(findings, outdir / "canary-scan-metadata.json")
    _save_metadata_cache(metadata_map, outdir)
    logger.log(f"Stage metadata: extracted metadata for {len(metadata_map)} files, {len(findings)} findings")
    return metadata_map, findings
