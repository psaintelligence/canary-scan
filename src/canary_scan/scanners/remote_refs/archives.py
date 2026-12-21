"""Archive inspection, safe extraction, pre-flight 7z bomb defense, and recursion."""

from __future__ import annotations

import contextlib
import hashlib
import os
import stat
import tarfile
import tempfile
import zipfile
from pathlib import Path

from canary_scan.lib.config import Severity
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.runners import RunLogger
from canary_scan.scanners.remote_refs.common import (
    TAR_EXTENSIONS,
    _is_zip_symlink,
    _quick_mime,
)


def _list_archive_members(path: str, logger: RunLogger) -> list[str]:
    try:
        path_lower = path.lower()
        if path_lower.endswith(".zip") or _is_zip(path):
            with zipfile.ZipFile(path) as z:
                return z.namelist()
        if path_lower.endswith(TAR_EXTENSIONS):
            with tarfile.open(path) as t:
                return t.getnames()
    except Exception as e:
        logger.log(f"archive list error {path}: {e}")
    return []


def _is_zip(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def _safe_zip_members(
    zip_file: zipfile.ZipFile,
    dest: Path,
    max_members: int | None = None,
    max_total_bytes: int | None = None,
) -> list[zipfile.ZipInfo]:
    from canary_scan.scanners import remote_refs as _pkg

    if max_members is None:
        max_members = _pkg.MAX_ARCHIVE_MEMBERS
    if max_total_bytes is None:
        max_total_bytes = _pkg.MAX_ARCHIVE_UNCOMPRESSED_BYTES
    max_member_size = _pkg.MAX_ZIP_MEMBER_SIZE

    safe_members: list[zipfile.ZipInfo] = []
    resolved_dest = dest.resolve()
    total_bytes = 0
    for info in zip_file.infolist():
        if len(safe_members) >= max_members:
            break
        if _is_zip_symlink(info):
            continue
        if info.filename.startswith(("/", "\\")):
            continue
        target_path = (dest / info.filename).resolve()
        if not (resolved_dest in target_path.parents or target_path == resolved_dest):
            continue
        raw_size = getattr(info, "file_size", 0)
        member_size = raw_size if isinstance(raw_size, int) else 0
        if member_size < 0 or member_size > max_member_size:
            continue
        if total_bytes + member_size > max_total_bytes:
            break
        total_bytes += member_size
        safe_members.append(info)
    return safe_members


def _safe_tar_members(
    tar_file: tarfile.TarFile,
    dest: Path,
    max_members: int | None = None,
    max_total_bytes: int | None = None,
) -> list[tarfile.TarInfo]:
    from canary_scan.scanners import remote_refs as _pkg

    if max_members is None:
        max_members = _pkg.MAX_ARCHIVE_MEMBERS
    if max_total_bytes is None:
        max_total_bytes = _pkg.MAX_ARCHIVE_UNCOMPRESSED_BYTES
    max_member_size = _pkg.MAX_ZIP_MEMBER_SIZE

    safe_members: list[tarfile.TarInfo] = []
    resolved_dest = dest.resolve()
    total_bytes = 0
    for info in tar_file.getmembers():
        if len(safe_members) >= max_members:
            break
        # Reject symlinks, hardlinks, devices, FIFOs, and any non-regular/non-directory entry
        if info.issym() or info.islnk() or info.isdev() or info.ischr() or info.isblk() or info.isfifo():
            continue
        if not (info.isfile() or info.isdir()):
            continue
        if info.name.startswith(("/", "\\")):
            continue
        target_path = (dest / info.name).resolve()
        if not (resolved_dest in target_path.parents or target_path == resolved_dest):
            continue
        raw_size = getattr(info, "size", 0)
        member_size = raw_size if isinstance(raw_size, int) else 0
        if member_size < 0 or member_size > max_member_size:
            continue
        if total_bytes + member_size > max_total_bytes:
            break
        total_bytes += member_size
        safe_members.append(info)
    return safe_members


def _inspect_7z_archive(path: str, logger: RunLogger) -> tuple[bool, bool, str]:
    """Run ``7z l -slt -p`` pre-flight check before extracting.

    Returns ``(can_extract, is_encrypted, reason)``.
    """
    from canary_scan.scanners import remote_refs as _pkg

    max_members = _pkg.MAX_ARCHIVE_MEMBERS
    max_uncompressed = _pkg.MAX_ARCHIVE_UNCOMPRESSED_BYTES
    max_member_size = _pkg.MAX_ZIP_MEMBER_SIZE

    result = _pkg.safe_subprocess(["7z", "l", "-slt", "-p", "--", path], logger=logger, timeout=60)
    combined = f"{result.stdout}\n{result.stderr}".lower()
    if result.returncode != 0:
        if "wrong password" in combined or "encrypted" in combined:
            return False, True, "Archive is encrypted / password-protected"
        return False, False, f"7z listing failed (rc={result.returncode})"

    stdout = result.stdout
    marker = "----------"
    body = stdout.split(marker, 1)[1] if marker in stdout else stdout

    member_count = 0
    total_bytes = 0
    for block in body.split("\n\n"):
        entry: dict[str, str] = {}
        for line in block.splitlines():
            if " = " in line:
                k, v = line.split(" = ", 1)
                entry[k.strip()] = v.strip()
        if not entry or "Path" not in entry:
            continue
        if entry.get("Encrypted") == "+":
            return False, True, f"Archive member is encrypted: {entry.get('Path', '')}"
        if entry.get("Folder") == "+":
            continue
        member_count += 1
        if member_count > max_members:
            msg = f"7z pre-flight member cap ({max_members}) exceeded for {path}"
            logger.log(msg)
            return False, False, msg
        raw_size = entry.get("Size", "0")
        try:
            size = int(raw_size) if raw_size else 0
        except ValueError:
            size = 0
        if size < 0 or size > max_member_size:
            msg = (
                f"7z pre-flight member size cap ({max_member_size}) exceeded by {entry.get('Path', '')} ({size} bytes)"
            )
            logger.log(msg)
            return False, False, msg
        total_bytes += size
        if total_bytes > max_uncompressed:
            msg = f"7z pre-flight uncompressed cap ({max_uncompressed}) exceeded for {path}"
            logger.log(msg)
            return False, False, msg

    return True, False, ""


def _extract_archive(path: str, dest: Path, logger: RunLogger) -> list[str]:
    from canary_scan.scanners import remote_refs as _pkg

    max_members = _pkg.MAX_ARCHIVE_MEMBERS
    max_uncompressed = _pkg.MAX_ARCHIVE_UNCOMPRESSED_BYTES
    max_member_size = _pkg.MAX_ZIP_MEMBER_SIZE

    dest.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    resolved_dest = dest.resolve()
    try:
        path_lower = path.lower()
        if _is_zip(path):
            with zipfile.ZipFile(path) as z:
                safe_members = _safe_zip_members(z, dest)
                total_written = 0
                for info in safe_members:
                    if info.is_dir() or info.filename.endswith("/"):
                        continue
                    remaining = max_uncompressed - total_written
                    if remaining <= 0:
                        logger.log(f"archive extract cap ({max_uncompressed} bytes) reached for {path}")
                        break
                    target_path = (dest / info.filename).resolve()
                    if resolved_dest not in target_path.parents:
                        continue
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    limit = min(max_member_size, remaining)
                    written = 0
                    exceeded = False
                    with z.open(info, "r") as src, open(target_path, "wb") as dst:
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > limit:
                                exceeded = True
                                break
                            dst.write(chunk)
                    if exceeded:
                        with contextlib.suppress(OSError):
                            target_path.unlink()
                        logger.log(f"archive extract member cap exceeded for {info.filename} in {path}")
                        continue
                    total_written += written
                    extracted.append(str(target_path))
        elif path_lower.endswith(TAR_EXTENSIONS):
            with tarfile.open(path) as t:
                safe_members = _safe_tar_members(t, dest)
                if hasattr(tarfile, "data_filter"):
                    t.extractall(dest, members=safe_members, filter="data")
                else:
                    t.extractall(dest, members=safe_members)
                for m in safe_members:
                    if not m.isfile():
                        continue
                    full_path = dest / m.name
                    if full_path.is_symlink():
                        continue
                    resolved_path = full_path.resolve()
                    if resolved_dest in resolved_path.parents and resolved_path.is_file():
                        extracted.append(str(resolved_path))
        else:
            can_extract, _is_encrypted, _reason = _inspect_7z_archive(path, logger)
            if not can_extract:
                return extracted
            # -snl disables following/extracting symlinks; -p (empty password) prevents interactive hang
            result = _pkg.safe_subprocess(
                ["7z", "x", "-snl", "-p", f"-o{dest}", "-y", "--", path],
                logger=logger,
                timeout=120,
            )
            if result.returncode == 0:
                total_bytes = 0
                for root, _, names in os.walk(dest, followlinks=False):
                    for n in names:
                        if len(extracted) >= max_members:
                            logger.log(f"7z extract member cap ({max_members}) reached for {path}")
                            break
                        full_path = Path(root) / n
                        try:
                            st = os.lstat(full_path)
                        except OSError:
                            continue
                        if not stat.S_ISREG(st.st_mode):
                            with contextlib.suppress(OSError):
                                full_path.unlink()
                            continue
                        resolved_path = full_path.resolve()
                        if resolved_dest not in resolved_path.parents:
                            continue
                        if total_bytes + st.st_size > max_uncompressed:
                            logger.log(f"7z extract byte cap ({max_uncompressed}) reached for {path}")
                            break
                        total_bytes += st.st_size
                        extracted.append(str(resolved_path))
                    if len(extracted) >= max_members or total_bytes > max_uncompressed:
                        break
    except Exception as e:
        logger.log(f"archive extract error {path}: {e}")
    return extracted


def c_archive(
    rec: FileRecord,
    logger: RunLogger,
    max_depth: int,
    enable_specialized: bool,
    depth: int,
    extract_root: Path | None = None,
    extra_patterns: tuple[str, ...] = (),
) -> list[Finding]:
    from canary_scan.scanners.remote_refs import route

    findings: list[Finding] = []
    path_lower = rec.path.lower()
    is_zip_file = path_lower.endswith(".zip") or _is_zip(rec.path)
    is_tar_file = path_lower.endswith(TAR_EXTENSIONS)

    # Check if ZIP has encrypted members
    if is_zip_file:
        try:
            with zipfile.ZipFile(rec.path) as z:
                for info in z.infolist():
                    if info.flag_bits & 0x1:
                        findings.append(
                            Finding.from_file_record(
                                rec,
                                "remote-refs",
                                "encrypted_file",
                                "zip_encrypt",
                                "Archive member is encrypted / password-protected",
                                info.filename,
                                "zipfile",
                                Severity.MEDIUM,
                                0.9,
                            )
                        )
                        return findings
        except Exception as e:
            err_msg = str(e).lower()
            if "encrypted" in err_msg or "password" in err_msg:
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "encrypted_file",
                        "zip_encrypt_error",
                        f"Archive decryption failed: {e}",
                        str(e),
                        "zipfile",
                        Severity.MEDIUM,
                        0.9,
                    )
                )
                return findings
    elif not is_tar_file:
        can_extract, is_encrypted, reason = _inspect_7z_archive(rec.path, logger)
        if is_encrypted:
            findings.append(
                Finding.from_file_record(
                    rec,
                    "remote-refs",
                    "encrypted_file",
                    "7z_encrypt",
                    reason,
                    reason,
                    "7z",
                    Severity.MEDIUM,
                    0.9,
                )
            )
            return findings
        if not can_extract:
            return findings

    members: list[str] = []
    if is_zip_file or is_tar_file:
        members = _list_archive_members(rec.path, logger)

    with contextlib.ExitStack() as stack:
        if extract_root is None:
            active_extract_root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="canary-scan-extract-")))
        else:
            active_extract_root = extract_root
        path_hash = hashlib.sha256(rec.path.encode("utf-8", errors="replace")).hexdigest()[:12]
        tmp_root = active_extract_root / f"{Path(rec.path).name}-d{depth}-{path_hash}"
        extracted = _extract_archive(rec.path, tmp_root, logger)
        if not extracted:
            if members:
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "remote-refs",
                        "archive_nested",
                        "archive",
                        f"Archive contains {len(members)} members requiring recursion",
                        str(members[:10]),
                        "canary-scan",
                        Severity.INFO,
                        0.5,
                        extras={"member_count": len(members), "depth": depth},
                    )
                )
            return findings
        findings.append(
            Finding.from_file_record(
                rec,
                "remote-refs",
                "archive_nested",
                "archive",
                f"Archive contains {len(extracted)} members requiring recursion",
                str([Path(p).name for p in extracted[:10]]),
                "canary-scan",
                Severity.INFO,
                0.5,
                extras={"member_count": len(extracted), "depth": depth},
            )
        )
        if depth >= max_depth:
            return findings
        from canary_scan.lib.type_detect import detect_bucket, extension_of
        from canary_scan.scanners.inventory import sha256_file

        for mpath in extracted:
            try:
                rel_member = Path(mpath).relative_to(tmp_root).as_posix()
            except ValueError:
                rel_member = os.path.relpath(mpath, tmp_root)
            try:
                member_sha = sha256_file(mpath)
                member_size = os.path.getsize(mpath)
            except OSError:
                member_sha = ""
                member_size = 0
            ext = extension_of(mpath)
            mime = _quick_mime(mpath)
            bucket = detect_bucket(mpath, mime, enable_specialized=enable_specialized)
            sub_rec = FileRecord(
                path=mpath,
                sha256=member_sha,
                size=member_size,
                mtime="",
                mime=mime,
                bucket=bucket,
                extension=ext,
            )
            sub_findings = route(
                sub_rec,
                bucket,
                logger,
                max_depth,
                enable_specialized,
                depth + 1,
                active_extract_root,
                extra_patterns=extra_patterns,
            )
            for sf in sub_findings:
                prefix = f"{mpath}!/"
                if sf.file.startswith(prefix):
                    sf.file = f"{rec.path}!/{rel_member}!/{sf.file[len(prefix) :]}"
                else:
                    sf.file = f"{rec.path}!/{rel_member}"
                findings.append(sf)
    return findings
