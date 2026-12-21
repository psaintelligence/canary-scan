"""Stage stego: steganography — steghide, opt-in stegseek."""

from __future__ import annotations

import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from canary_scan.lib.config import Bucket, Severity
from canary_scan.lib.io import write_jsonl
from canary_scan.lib.models import FileRecord, Finding, make_error_finding
from canary_scan.lib.runners import RunLogger, safe_subprocess

STEGHIDE_EXTS = {".jpg", ".jpeg", ".bmp", ".wav", ".au"}
DEFAULT_MAX_IMAGE_PIXELS = 89_478_485  # Pillow default decompression bomb guard


def _process_stego_record(rec: FileRecord, logger: RunLogger, crack_steg: str | None) -> list[Finding]:
    try:
        return scan_image(rec, logger, crack_steg)
    except Exception as e:
        logger.log(f"Stage stego: error on {rec.path}: {e}")
        return [make_error_finding(rec, "stego", f"stego stage error: {e}")]


def run(
    records: list[FileRecord],
    outdir: Path,
    logger: RunLogger,
    crack_steg: str | None = None,
    workers: int = 4,
) -> list[Finding]:
    from rich.console import Console
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeRemainingColumn

    findings: list[Finding] = []
    stego_records = [
        rec for rec in records if Bucket(rec.bucket) == Bucket.IMAGE or rec.extension.lower() in STEGHIDE_EXTS
    ]
    err_console = Console(stderr=True)

    with ProcessPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_process_stego_record, rec, logger, crack_steg) for rec in stego_records]
        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeRemainingColumn(),
            transient=True,
            console=err_console,
        ) as progress:
            task = progress.add_task("Auditing images / steganography...", total=len(stego_records))
            for future in futures:
                try:
                    findings.extend(future.result())
                except Exception as e:
                    logger.log(f"Stage stego: future error: {e}")
                progress.advance(task)

    write_jsonl(findings, outdir / "canary-scan-stego.json")
    logger.log(f"Stage stego: {len(findings)} steganography findings")
    return findings


def scan_image(rec: FileRecord, logger: RunLogger, crack_steg: str | None) -> list[Finding]:
    findings: list[Finding] = []
    ext = rec.extension.lower()

    if ext in STEGHIDE_EXTS:
        result = safe_subprocess(["steghide", "info", "-p", "", "--", rec.path], logger=logger, timeout=30)
        combined = f"{result.stdout}\n{result.stderr}".lower()
        if result.returncode == 0 and "embedded file" in combined:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "stego",
                    "steg_carrier",
                    "steghide",
                    "steghide reports this file is a steganography carrier",
                    (result.stdout or result.stderr)[:500],
                    "steghide",
                    Severity.HIGH,
                    0.7,
                )
            )
        if crack_steg:
            with tempfile.TemporaryDirectory(prefix="canary-scan-stegseek-") as tmpdir:
                out_file = Path(tmpdir) / "stegseek.out"
                crack_result = safe_subprocess(
                    ["stegseek", "--", rec.path, crack_steg, str(out_file)],
                    logger=logger,
                    timeout=300,
                    cwd=tmpdir,
                )
                crack_combined = f"{crack_result.stdout}\n{crack_result.stderr}"
                if crack_result.returncode == 0 and (
                    out_file.exists() or "found passphrase" in crack_combined.lower() or crack_result.stdout.strip()
                ):
                    findings.append(
                        Finding.from_file_record(
                            rec,
                            "stego",
                            "steg_payload",
                            "stegseek",
                            "stegseek cracked steghide payload (password found)",
                            crack_combined.strip()[:1000],
                            "stegseek",
                            Severity.CRITICAL,
                            0.95,
                        )
                    )
    elif ext == ".png":
        result = safe_subprocess(["pngcheck", "--", rec.path], logger=logger, timeout=30)
        if not result.timed_out and not result.file_not_found and result.returncode != 0:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "stego",
                    "steg_carrier",
                    "pngcheck",
                    "pngcheck reports PNG file structure anomaly or trailing data",
                    result.stdout[:500] if result.stdout else result.stderr[:500],
                    "pngcheck",
                    Severity.HIGH,
                    0.7,
                )
            )

    # EXIF thumbnail mismatch check
    if ext in (".jpg", ".jpeg", ".png", ".tiff", ".tif"):
        try:
            thumb_result = safe_subprocess(
                ["exiftool", "-b", "-ThumbnailImage", "--", rec.path],
                logger=logger,
                timeout=30,
                binary=True,
            )
            if thumb_result.returncode == 0 and thumb_result.stdout_bytes:
                thumb_bytes = thumb_result.stdout_bytes
                import io

                from PIL import Image

                if Image.MAX_IMAGE_PIXELS is None:
                    Image.MAX_IMAGE_PIXELS = DEFAULT_MAX_IMAGE_PIXELS

                with Image.open(rec.path) as img_main, Image.open(io.BytesIO(thumb_bytes)) as img_thumb:
                    if img_main.height == 0 or img_thumb.height == 0:
                        return findings
                    ratio_main = img_main.width / img_main.height
                    ratio_thumb = img_thumb.width / img_thumb.height
                    ratio_mismatch = abs(ratio_main - ratio_thumb) > 0.15

                    def get_ahash(img: Image.Image) -> str:
                        small = img.resize((8, 8), Image.Resampling.LANCZOS).convert("L")
                        if hasattr(small, "get_flattened_data"):
                            pixels = [int(p) for p in small.get_flattened_data()]  # type: ignore[arg-type]
                        else:
                            pixels = [int(p) for p in small.getdata()]  # type: ignore[arg-type]
                        avg = sum(pixels) / 64
                        return "".join("1" if p > avg else "0" for p in pixels)

                    hash_main = get_ahash(img_main)
                    hash_thumb = get_ahash(img_thumb)
                    hamming_dist = sum(c1 != c2 for c1, c2 in zip(hash_main, hash_thumb, strict=True))

                    if ratio_mismatch or hamming_dist > 12:
                        evidence = f"Hamming: {hamming_dist}/64, Main aspect: {ratio_main:.2f}, Thumb aspect: {ratio_thumb:.2f}"
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "stego",
                                "steg_carrier",
                                "thumbnail_mismatch",
                                "EXIF thumbnail does not match the main image (potential stego/hidden content)",
                                evidence,
                                "exiftool+pillow",
                                Severity.HIGH,
                                0.8,
                            )
                        )
        except Exception as e:
            logger.log(f"Stage stego: error during thumbnail mismatch check on {rec.path}: {e}")

    # QR code detection
    if ext in (".jpg", ".jpeg", ".png", ".tiff", ".tif"):
        try:
            import re

            from PIL import Image
            from pyzbar import pyzbar  # type: ignore[import-untyped]

            if Image.MAX_IMAGE_PIXELS is None:
                Image.MAX_IMAGE_PIXELS = DEFAULT_MAX_IMAGE_PIXELS

            URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
            FTP_RE = re.compile(r"ftp://[^\s\"'<>]+", re.IGNORECASE)
            UNC_RE = re.compile(r"\\\\[\w.-]+\\[\w.-]+")

            with Image.open(rec.path) as img:
                decoded = pyzbar.decode(img)
                for code in decoded:
                    data_str = code.data.decode("utf-8", errors="replace")
                    found_targets = []
                    found_targets.extend(URL_RE.findall(data_str))
                    found_targets.extend(FTP_RE.findall(data_str))
                    found_targets.extend(UNC_RE.findall(data_str))

                    for target in found_targets:
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "stego",
                                "active_url",
                                "qr_code_url",
                                f"Image QR code contains remote callback: {target}",
                                target,
                                "pyzbar",
                                Severity.HIGH,
                                0.9,
                            )
                        )
        except ImportError:
            pass
        except Exception as e:
            logger.log(f"Stage stego: error during QR code detection on {rec.path}: {e}")

    return findings
