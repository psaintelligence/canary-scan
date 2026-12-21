"""Filtering, severity calibration, allowlist/denylist, and confidence score utilization."""

from __future__ import annotations

import copy
import json
import logging
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse

from canary_scan.lib.config import Severity
from canary_scan.lib.models import Finding

logger = logging.getLogger(__name__)

# Domains that are common schema/namespace authorities and very unlikely to host
# canary callbacks. Note: hosting providers (github.com, google.com, etc.) are
# intentionally excluded — they are trivially usable for canarytokens and
# tracker callbacks. Users can extend via --allowlist.
BENIGN_DOMAINS = {
    "w3.org",
    "xmlsoap.org",
    "openxmlformats.org",
    "oasis-open.org",
    "purl.org",
    "ietf.org",
    "schema.org",
    "xml.org",
}

URL_BEARING_CATEGORIES = ("active_url", "tracking_pixel", "external_entity", "hyperlink")
CALIBRATION_CATEGORIES = ("active_url", "tracking_pixel")

SEVERITY_RANK_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_SORT_KEY = {s: i for i, s in enumerate(SEVERITY_RANK_ORDER)}


def _is_url_finding(f: Finding) -> bool:
    return f.category in URL_BEARING_CATEGORIES or (f.category == "javascript" and f.subcategory == "script_src")


def _is_metadata_finding(f: Finding) -> bool:
    return f.stage == "metadata" or f.category.startswith("metadata_") or f.category == "suspicious_metadata_field"


def _get_domain(url: str) -> str:
    try:
        clean_url = url.strip()
        if not clean_url:
            return ""
        if clean_url.startswith("\\\\"):
            # Convert UNC path \\server\share\... to //server/share/... for urlparse
            clean_url = "//" + clean_url[2:].replace("\\", "/")
        elif "://" not in clean_url and not clean_url.startswith("//"):
            clean_url = "//" + clean_url
        parsed = urlparse(clean_url)
        if parsed.hostname:
            return parsed.hostname.lower()
        return ""
    except ValueError:
        return ""


def _domain_match(domain: str, patterns: set[str]) -> bool:
    if not domain:
        return False
    if domain in patterns:
        return True
    parts = domain.split(".")
    for i in range(len(parts)):
        parent = ".".join(parts[i:])
        if parent in patterns or f"*.{parent}" in patterns:
            return True
    return False


class FilterEngine:
    def __init__(self, allowlist_path: Path | None = None, denylist_path: Path | None = None) -> None:
        self.allowlist_domains: set[str] = set()
        self.allowlist_urls: set[str] = set()
        self.allowlist_metadata: dict[str, list[str]] = {}
        self.allowlist_files: set[str] = set()

        self.denylist_domains: set[str] = set()
        self.denylist_urls: set[str] = set()
        self.denylist_metadata: dict[str, list[str]] = {}
        self.denylist_files: set[str] = set()

        self._load_rules(allowlist_path, is_allow=True)
        self._load_rules(denylist_path, is_allow=False)

    def _load_rules(self, path: Path | None, is_allow: bool) -> None:
        if path is None:
            return
        rule_kind = "allowlist" if is_allow else "denylist"
        if not path.exists():
            msg = f"WARNING: {rule_kind} file not found: {path}"
            logger.warning(msg)
            sys.stderr.write(f"{msg}\n")
            return
        try:
            if path.suffix == ".json":
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    domains = {str(d).strip().lower() for d in data.get("domains", []) if str(d).strip()}
                    urls = set(data.get("urls", []))
                    raw_metadata = data.get("metadata", {})
                    metadata = (
                        {str(k).lower(): v for k, v in raw_metadata.items()} if isinstance(raw_metadata, dict) else {}
                    )
                    files = set(data.get("files", []))

                    if is_allow:
                        self.allowlist_domains.update(domains)
                        self.allowlist_urls.update(urls)
                        self.allowlist_metadata.update(metadata)
                        self.allowlist_files.update(files)
                    else:
                        self.denylist_domains.update(domains)
                        self.denylist_urls.update(urls)
                        self.denylist_metadata.update(metadata)
                        self.denylist_files.update(files)
                elif isinstance(data, list):
                    norm_domains = {str(d).strip().lower() for d in data if str(d).strip()}
                    if is_allow:
                        self.allowlist_domains.update(norm_domains)
                    else:
                        self.denylist_domains.update(norm_domains)
                else:
                    msg = f"WARNING: unsupported JSON structure in {rule_kind} file {path}: expected object or array"
                    logger.warning(msg)
                    sys.stderr.write(f"{msg}\n")
            else:
                with open(path, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            if is_allow:
                                self.allowlist_domains.add(line.lower())
                            else:
                                self.denylist_domains.add(line.lower())
        except Exception as e:
            msg = f"WARNING: failed to load {rule_kind} file {path}: {e}"
            logger.warning(msg)
            sys.stderr.write(f"{msg}\n")

    def evaluate(self, findings: list[Finding]) -> list[Finding]:
        # Count unique files per domain to assess uniqueness
        domain_to_files: dict[str, set[str]] = defaultdict(set)
        all_files: set[str] = set()

        for f in findings:
            all_files.add(f.file)
            if f.category in CALIBRATION_CATEGORIES and f.evidence:
                domain = _get_domain(f.evidence)
                if domain:
                    domain_to_files[domain].add(f.file)

        evaluated: list[Finding] = []

        for orig in findings:
            f = copy.copy(orig)
            is_url = _is_url_finding(f)
            is_meta = _is_metadata_finding(f)
            sub = f.subcategory.lower()
            domain = _get_domain(f.evidence) if (is_url and f.evidence) else ""

            # 1. Allowlist suppression
            if f.file in self.allowlist_files:
                continue
            if is_url and f.evidence:
                if f.evidence in self.allowlist_urls:
                    continue
                if domain and _domain_match(domain, self.allowlist_domains):
                    continue
            if is_meta and sub in self.allowlist_metadata:
                allowed_vals = self.allowlist_metadata[sub]
                if any(val in f.evidence for val in allowed_vals):
                    continue

            # 2. Denylist elevation
            is_denied = False
            if f.file in self.denylist_files:
                is_denied = True
            elif is_url and f.evidence:
                if f.evidence in self.denylist_urls or (domain and _domain_match(domain, self.denylist_domains)):
                    is_denied = True
            elif is_meta and sub in self.denylist_metadata:
                denied_vals = self.denylist_metadata[sub]
                if any(val in f.evidence for val in denied_vals):
                    is_denied = True

            if is_denied:
                f.severity = Severity.CRITICAL.value
                f.confidence = 1.0
                evaluated.append(f)
                continue

            # 3. Severity Calibration and Uniqueness Heuristics
            if f.category in CALIBRATION_CATEGORIES and f.evidence and domain:
                # Check for standard benign domains
                if _domain_match(domain, BENIGN_DOMAINS):
                    f.severity = Severity.INFO.value
                    f.confidence = 0.2
                else:
                    # Assess uniqueness based on unique file count
                    num_files = len(domain_to_files[domain])
                    if num_files == 1:
                        f.severity = Severity.CRITICAL.value
                        f.confidence = min(1.0, f.confidence + 0.1)
                    elif num_files > 20:
                        f.severity = Severity.LOW.value
                        f.confidence = max(0.3, f.confidence - 0.2)
                    elif num_files > 5:
                        f.severity = Severity.MEDIUM.value
                        f.confidence = max(0.5, f.confidence - 0.1)

            evaluated.append(f)

        # 4. Sorting: Severity rank first, then confidence descending
        evaluated.sort(key=lambda x: (SEVERITY_SORT_KEY.get(x.severity, 99), -x.confidence))
        return evaluated
