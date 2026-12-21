"""Stage uniqueness: uniqueness / near-duplicate fingerprinting — per-bucket clustering."""

from __future__ import annotations

import contextlib
import hashlib
import re
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any

from canary_scan.lib.config import Bucket, Severity
from canary_scan.lib.io import write_jsonl
from canary_scan.lib.models import FileRecord, Finding
from canary_scan.lib.runners import RunLogger, safe_subprocess

MAX_IMAGE_COMPARISONS = 50
MAX_PAIRWISE_IMAGE_GROUP = 10


def _meta_get(meta: dict[str, Any], *names: str) -> Any:
    """Lookup any of ``names`` in an ExifTool metadata dict, stripping ``Group:`` prefixes."""
    for name in names:
        if name in meta:
            return meta[name]
    target_set = set(names)
    for key, value in meta.items():
        if key.split(":", 1)[-1] in target_set:
            return value
    return None


def _process_cluster(
    cluster_id: str,
    members: list[FileRecord],
    metadata: dict[str, dict],
    outdir: Path,
    logger: RunLogger,
    min_cluster_size: int,
) -> list[Finding]:
    findings: list[Finding] = []
    if len(members) < min_cluster_size:
        return findings
    try:
        diffs = _find_fingerprint_diffs(members, metadata, outdir, logger)
        for diff in diffs:
            for rec in members:
                findings.append(
                    Finding.from_file_record(
                        rec,
                        "uniqueness",
                        "unique_fingerprint",
                        diff.field,
                        f"Near-duplicate cluster differs by {diff.field}: {diff.description}",
                        diff.evidence,
                        "canary-scan",
                        Severity.MEDIUM,
                        0.8,
                        extras={"cluster_id": cluster_id, "cluster_size": len(members)},
                    )
                )
    except Exception as e:
        logger.log(f"Stage uniqueness: error on cluster {cluster_id}: {e}")
        from canary_scan.lib.models import make_error_finding

        for rec in members:
            findings.append(make_error_finding(rec, "uniqueness", f"uniqueness stage error: {e}"))
    return findings


def run(
    records: list[FileRecord],
    metadata: dict[str, dict],
    outdir: Path,
    logger: RunLogger,
    min_cluster_size: int = 2,
    fuzzy: bool = False,
    workers: int = 4,
) -> list[Finding]:
    from concurrent.futures import ProcessPoolExecutor

    from rich.console import Console
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeRemainingColumn

    findings: list[Finding] = []
    clusters = _build_clusters(records, metadata, fuzzy)
    logger.log(f"Stage uniqueness: {len(clusters)} clusters from {len(records)} files")

    active_clusters = {cid: mems for cid, mems in clusters.items() if len(mems) >= min_cluster_size}
    err_console = Console(stderr=True)

    with ProcessPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(_process_cluster, cid, mems, metadata, outdir, logger, min_cluster_size)
            for cid, mems in active_clusters.items()
        ]
        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeRemainingColumn(),
            transient=True,
            console=err_console,
        ) as progress:
            task = progress.add_task("Analyzing near-duplicate uniqueness...", total=len(futures))
            for future in futures:
                try:
                    findings.extend(future.result())
                except Exception as e:
                    logger.log(f"Stage uniqueness: future error: {e}")
                progress.advance(task)

    write_jsonl(findings, outdir / "canary-scan-unique-clusters.json")
    logger.log(f"Stage uniqueness: {len(findings)} uniqueness findings")
    return findings


class Diff:
    def __init__(self, field: str, description: str, evidence: str) -> None:
        self.field = field
        self.description = description
        self.evidence = evidence


def _build_clusters(
    records: list[FileRecord],
    metadata: dict[str, dict],
    fuzzy: bool,
) -> dict[str, list[FileRecord]]:
    clusters: dict[str, list[FileRecord]] = defaultdict(list)
    for rec in records:
        meta = metadata.get(rec.path, {})
        key_parts = [rec.bucket.value]
        page_count = _extract_page_count(meta)
        if page_count:
            key_parts.append(f"pages={page_count}")
        producer = str(_meta_get(meta, "Producer") or "")
        creator = str(_meta_get(meta, "Creator") or "")
        if fuzzy:
            producer = re.sub(r"v?\d[\d.]+", "", producer).strip()
            creator = re.sub(r"v?\d[\d.]+", "", creator).strip()
        if producer:
            key_parts.append(f"prod={producer}")
        if creator:
            key_parts.append(f"creat={creator}")
        clusters["|".join(key_parts)].append(rec)
    return dict(clusters)


def _extract_page_count(meta: dict) -> str:
    val = _meta_get(meta, "PageCount", "Pages")
    return str(val) if val is not None else ""


def _find_fingerprint_diffs(
    members: list[FileRecord],
    metadata: dict[str, dict],
    outdir: Path,
    logger: RunLogger,
) -> list[Diff]:
    diffs: list[Diff] = []

    bucket = Bucket(members[0].bucket)
    match bucket:
        case Bucket.PDF:
            diffs = _diff_pdfs(members, outdir, logger, metadata)
        case Bucket.RTF:
            diffs = _diff_text(members)
        case Bucket.OOXML:
            diffs = _diff_ooxml(members)
        case Bucket.ODF:
            diffs = _diff_odf(members)
        case Bucket.OLE:
            diffs = _diff_text(members)
        case Bucket.IMAGE:
            diffs = _diff_images(members, metadata, logger)
        case _:
            diffs = _diff_metadata(members, metadata)

    return diffs


def _diff_pdfs(
    members: list[FileRecord], outdir: Path, logger: RunLogger, metadata: dict[str, dict] | None = None
) -> list[Diff]:
    diffs: list[Diff] = []
    if len(members) < 2:
        return diffs

    if metadata:
        pdf_fields = {}
        for rec in members:
            meta = metadata.get(rec.path, {})
            fields_list = meta.get("FormFields", [])
            fields_map = {}
            for f in fields_list:
                key = f.get("t") or f.get("obj")
                if key:
                    fields_map[key] = f
            pdf_fields[rec.path] = fields_map

        all_field_keys = set()
        for fields_map in pdf_fields.values():
            all_field_keys.update(fields_map.keys())

        mismatches = []
        for key in all_field_keys:
            values = {}
            tooltips = {}
            names = {}
            for rec in members:
                f = pdf_fields[rec.path].get(key, {})
                values[rec.path] = f.get("v")
                tooltips[rec.path] = f.get("tu")
                names[rec.path] = f.get("t")

            unique_values = set(values.values())
            unique_tooltips = set(tooltips.values())
            unique_names = set(names.values())

            if len(unique_values) > 1:
                evidence_items = [f"{Path(p).name}: {v!r}" for p, v in values.items()]
                mismatches.append(f"field '{key}' value differs ({', '.join(evidence_items)})")
            if len(unique_tooltips) > 1:
                evidence_items = [f"{Path(p).name}: {t!r}" for p, t in tooltips.items()]
                mismatches.append(f"field '{key}' tooltip differs ({', '.join(evidence_items)})")
            if len(unique_names) > 1:
                evidence_items = [f"{Path(p).name}: {n!r}" for p, n in names.items()]
                mismatches.append(f"field '{key}' name differs ({', '.join(evidence_items)})")

        if mismatches:
            diffs.append(
                Diff(
                    "pdf_form_field",
                    "interactive form field value/name differs among near-duplicates",
                    "; ".join(mismatches),
                )
            )
    normalized: list[str] = []
    tmp_dir = outdir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=tmp_dir, prefix="canary-scan-pdf-") as work_dir_str:
            work_dir = Path(work_dir_str)
            for idx, rec in enumerate(members):
                tmp = work_dir / f"canary-scan-qdf-{idx}-{rec.sha256[:12]}.pdf"
                result = safe_subprocess(
                    ["qpdf", "--qdf", "--", rec.path, str(tmp)],
                    logger=logger,
                    timeout=60,
                )
                if result.returncode == 0 and tmp.exists():
                    normalized.append(tmp.read_text(encoding="utf-8", errors="replace"))

            normalized_hashes = {hashlib.sha256(n.encode()).hexdigest() for n in normalized}
            if len(normalized) >= 2 and len(normalized_hashes) > 1:
                diffs.append(
                    Diff(
                        "pdf_normalized_bytes",
                        "normalized PDF bodies differ (potential per-recipient watermark)",
                        "qpdf --qdf diff",
                    )
                )
            elif len(normalized) >= 2:
                # Render the first page of each near-duplicate PDF to PNG and compare
                # both by hash and — when ImageMagick `compare` is available — by actual
                # pixel difference count. The pixel-diff evidence is what surfaces
                # tracking dots / yellow-dot watermarks that survive hash-identical
                # rendering pipelines.
                valid_pngs: list[tuple[Path, str]] = []
                for idx, rec in enumerate(members):
                    png_path = work_dir / f"canary-scan-page-{idx}-{rec.sha256[:12]}.png"
                    result = safe_subprocess(
                        ["mutool", "draw", "-o", str(png_path), "-r", "150", "--", rec.path, "1"],
                        logger=logger,
                        timeout=30,
                    )
                    if result.returncode == 0 and png_path.exists():
                        png_data = png_path.read_bytes()
                        valid_pngs.append((png_path, hashlib.sha256(png_data).hexdigest()))
                if len(valid_pngs) >= 2 and len({h for _, h in valid_pngs}) > 1:
                    # Try to quantify the visual difference with ImageMagick on the first differing pair.
                    base_path, base_hash = valid_pngs[0]
                    other_path = next(p for p, h in valid_pngs[1:] if h != base_hash)
                    ae_evidence = ""
                    cmp = safe_subprocess(
                        ["compare", "-metric", "AE", "--", str(base_path), str(other_path), "/dev/null"],
                        logger=logger,
                        timeout=30,
                    )
                    if cmp.returncode in (0, 1) and cmp.stderr.strip():
                        try:
                            ae = int(cmp.stderr.strip())
                            ae_evidence = f" (pixel diff vs first member: {ae} pixels)"
                        except ValueError:
                            pass
                    diffs.append(
                        Diff(
                            "pdf_pixel_diff",
                            "rendered PDF pages differ visually (potential yellow dots or per-recipient watermark)",
                            "mutool draw page diff" + ae_evidence,
                        )
                    )
    finally:
        with contextlib.suppress(OSError):
            tmp_dir.rmdir()
    return diffs


def _diff_text(members: list[FileRecord]) -> list[Diff]:
    diffs: list[Diff] = []
    if len(members) < 2:
        return diffs
    contents = []
    for rec in members:
        try:
            with open(rec.path, encoding="utf-8", errors="replace") as f:
                contents.append(f.read())
        except OSError:
            contents.append("")
    hashes = {hashlib.sha256(c.encode()).hexdigest() for c in contents}
    if len(hashes) > 1:

        def canonicalize(text: str) -> str:
            text = text.lstrip("\ufeff")
            text = text.replace("\r\n", "\n").replace("\r", "\n")
            lines = [line.rstrip() for line in text.split("\n")]
            return "\n".join(lines).strip()

        canon_hashes = {hashlib.sha256(canonicalize(c).encode()).hexdigest() for c in contents}
        if len(canon_hashes) == 1:
            diffs.append(
                Diff(
                    "canonicalization_diff",
                    "files differ only by canonicalization (whitespace/newlines) (potential fingerprinting)",
                    "whitespace/newline differences",
                )
            )
        else:
            diffs.append(Diff("raw_text_bytes", "file bodies differ among near-duplicates", "raw text hash differs"))
    return diffs


def _diff_ooxml(members: list[FileRecord]) -> list[Diff]:
    diffs: list[Diff] = []
    if len(members) < 2:
        return diffs
    fingerprints: list[tuple[str, str]] = []
    summaries: list[str] = []
    for rec in members:
        try:
            with zipfile.ZipFile(rec.path) as z:
                core = (
                    z.read("docProps/core.xml").decode("utf-8", errors="replace")
                    if "docProps/core.xml" in z.namelist()
                    else ""
                )
        except (zipfile.BadZipFile, OSError):
            core = ""
        guid_m = re.search(r"<(?:cp:|)guid[^>]*>([^<]+)<", core, re.IGNORECASE)
        rev_m = re.search(r"<(?:cp:|)revision[^>]*>([^<]+)<", core, re.IGNORECASE)
        guid_val = guid_m.group(1).strip() if guid_m else ""
        rev_val = rev_m.group(1).strip() if rev_m else ""
        fingerprints.append((guid_val, rev_val))
        if guid_val or rev_val:
            parts = []
            if guid_val:
                parts.append(f"guid={guid_val}")
            if rev_val:
                parts.append(f"rev={rev_val}")
            summaries.append(f"{Path(rec.path).name}({', '.join(parts)})")
    if len(set(fingerprints)) > 1:
        diffs.append(
            Diff(
                "core_xml_guid_revision",
                "OOXML core.xml GUID or revision differs among near-duplicates",
                " | ".join(summaries),
            )
        )
    return diffs


def _diff_odf(members: list[FileRecord]) -> list[Diff]:
    diffs: list[Diff] = []
    if len(members) < 2:
        return diffs
    max_meta_bytes = 5 * 1024 * 1024
    fingerprints: list[tuple[str, str, str, str, tuple[tuple[str, str], ...]]] = []
    summaries: list[str] = []
    for rec in members:
        meta_xml = ""
        try:
            with zipfile.ZipFile(rec.path) as z:
                if "meta.xml" in z.namelist():
                    info = z.getinfo("meta.xml")
                    if not (info.flag_bits & 0x1) and info.file_size <= max_meta_bytes:
                        with z.open(info, "r") as stream:
                            data = stream.read(max_meta_bytes + 1)
                        if len(data) <= max_meta_bytes:
                            meta_xml = data.decode("utf-8", errors="replace")
        except (zipfile.BadZipFile, OSError, RuntimeError):
            meta_xml = ""

        def _extract_tag(tag: str, xml_text: str = meta_xml) -> str:
            m = re.search(rf"<{tag}[^>]*>([^<]*)</{tag}>", xml_text, re.IGNORECASE)
            return m.group(1).strip() if m else ""

        creator = _extract_tag("dc:creator")
        initial_creator = _extract_tag("meta:initial-creator")
        editing_cycles = _extract_tag("meta:editing-cycles")
        generator = _extract_tag("meta:generator")
        user_defined = tuple(
            sorted(
                (m.group(1).strip(), m.group(2).strip())
                for m in re.finditer(
                    r'<meta:user-defined[^>]*meta:name=["\']([^"\']+)["\'][^>]*>([^<]*)</meta:user-defined>',
                    meta_xml,
                    re.IGNORECASE,
                )
            )
        )
        fp = (creator, initial_creator, editing_cycles, generator, user_defined)
        fingerprints.append(fp)
        parts = []
        if creator:
            parts.append(f"creator={creator}")
        if initial_creator:
            parts.append(f"initial={initial_creator}")
        if editing_cycles:
            parts.append(f"cycles={editing_cycles}")
        if generator:
            parts.append(f"gen={generator}")
        if user_defined:
            parts.append("user=" + ",".join(f"{k}={v}" for k, v in user_defined))
        if parts:
            summaries.append(f"{Path(rec.path).name}({', '.join(parts)})")

    if len(set(fingerprints)) > 1:
        diffs.append(
            Diff(
                "odf_meta_xml",
                "ODF meta.xml metadata differs among near-duplicates",
                " | ".join(summaries),
            )
        )
    return diffs


def _diff_images(members: list[FileRecord], metadata: dict[str, dict], logger: RunLogger) -> list[Diff]:
    diffs: list[Diff] = []
    if len(members) < 2:
        return diffs
    dim_groups: dict[str, list[tuple[int, FileRecord]]] = defaultdict(list)
    for idx, rec in enumerate(members):
        meta = metadata.get(rec.path, {})
        w = _meta_get(meta, "ImageWidth", "ExifImageWidth")
        h = _meta_get(meta, "ImageHeight", "ExifImageHeight")
        dim_key = f"{'' if w is None else w}x{'' if h is None else h}"
        dim_groups[dim_key].append((idx, rec))
    sizes = set(dim_groups.keys())
    if len(sizes) > 1:
        diffs.append(Diff("image_dimensions", "image dimensions differ among near-duplicates", str(sorted(sizes))))

    # Group by identical dimensions and cap total comparisons to avoid O(N^2) explosion.
    max_ae = 0
    max_pair: tuple[int, int] | None = None
    comparisons = 0
    for group in dim_groups.values():
        if len(group) < 2:
            continue
        if len(group) <= MAX_PAIRWISE_IMAGE_GROUP:
            pairs = [(group[a], group[b]) for a in range(len(group)) for b in range(a + 1, len(group))]
        else:
            # For large clusters, compare each member against the first member in O(N).
            pairs = [(group[0], group[b]) for b in range(1, len(group))]

        for (i, rec_i), (j, rec_j) in pairs:
            if comparisons >= MAX_IMAGE_COMPARISONS:
                logger.log(
                    f"Stage uniqueness: capped image pixel comparisons at {MAX_IMAGE_COMPARISONS} for cluster of {len(members)}"
                )
                break
            comparisons += 1
            result = safe_subprocess(
                ["compare", "-metric", "AE", "--", rec_i.path, rec_j.path, "/dev/null"],
                logger=logger,
                timeout=30,
            )
            if result.returncode in (0, 1) and result.stderr.strip():
                try:
                    ae = int(result.stderr.strip())
                    if ae > max_ae:
                        max_ae = ae
                        max_pair = (i, j)
                except ValueError:
                    pass
        if comparisons >= MAX_IMAGE_COMPARISONS:
            break

    if 0 < max_ae < 1000 and max_pair is not None:
        i, j = max_pair
        diffs.append(
            Diff(
                "pixel_diff",
                f"images differ by {max_ae} pixels (members {i} vs {j}; subtle watermark?)",
                str(max_ae),
            )
        )
    return diffs


def _diff_metadata(members: list[FileRecord], metadata: dict[str, dict]) -> list[Diff]:
    diffs: list[Diff] = []
    if len(members) < 2:
        return diffs
    keys_to_check = ("DocumentID", "InstanceID", "OriginalDocumentID", "GUID", "DocId")
    for key in keys_to_check:
        vals: set[str] = set()
        for rec in members:
            meta = metadata.get(rec.path, {})
            raw_val = _meta_get(meta, key)
            val = "" if raw_val is None else str(raw_val)
            if val:
                vals.add(val)
        if len(vals) > 1:
            diffs.append(Diff(key.lower(), f"metadata field {key} differs among near-duplicates", str(sorted(vals))))
    return diffs
