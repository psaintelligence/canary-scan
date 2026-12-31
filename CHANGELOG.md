# Changelog

All notable changes to `canary-scan` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2027-01-01

### Fixed
- Classified `.bz2`, `.tbz2`, `.xz`, `.txz` and `bzip2`/`xz compressed` MIME types into `Bucket.ARCHIVE` so compressed tarballs are scanned by `c_archive`.
- Added `file://`, `dns://`, and `ms-officecmd`/`ms-msdt` URI scanning to `c_email` HTML parts.
- Fixed stale `Makefile` `--bucket` example, updated stage/install/file-types docs (`canary-scan-inventory-records.json`, in-process `pdf_inspect`, Docker optional tools note), aligned `pyproject.toml` to PEP 639 SPDX `license = "Apache-2.0"` with `"Bug Tracker"` URL, and added workflow `concurrency:` groups.

## [0.3.1] - 2026-12-21

### Fixed
- Wrote CycloneDX SBOM to `canary-scan-sbom.cdx.json` at the repo root (outside `dist/`) in `.github/workflows/publish.yml` so `trivy-action` does not fail on a missing `sbom/` directory during release publishing.

## [0.3.0] - 2026-12-21

### Breaking Changes
- Raised minimum supported Python version to **>=3.12** (drops EOL Python 3.10 and 3.11), eliminating 65 OSV advisories resolved under `<3.11` / `<3.11.5` fork markers in `uv.lock` (`pillow==12.3.0`, `soupsieve==2.10`).
- Separated raw inventory `FileRecord` storage into `canary-scan-inventory-records.json`; `canary-scan-inventory.json` now contains only `no_bucket_check` findings (`orchestrator._load_inventory()` retains fallback loading for legacy output directories).
- Runtime scanner exceptions now emit `category="scan_error"` instead of `no_bucket_check`.
- Removed unused optional dependency `peepdf` from `DEPS` and promoted core Python deps `extract_msg` and `liblnk-python` to `required` in `DEPS`.

### Added
- Pre-flight `7z l -slt -p` inspection before `7z x` extraction to block decompression bombs and flag encrypted 7z/RAR/ISO/CAB archives (`encrypted_file` / `7z_encrypt`).
- Dedicated `Bucket.SPECIALIZED` scanners (`c_specialized`) for fonts (`fonttools`), DICOM (`pydicom`), audio (`mutagen`), video (`ffprobe`), iWork (`.pages`/`.numbers`/`.key`), and OneNote (`.one`).
- In-process single-pass `pdf_inspect.py` wrappers for bundled `pdfid`, `pdf_parser`, and `rtfdump` (eliminates 8–9 subprocess spawns per PDF and Python 3.14 untested banner).
- User-configurable `--canary-patterns` CLI option, built-in `CANARYTOKEN_DOMAINS` (`canarytokens.com`, `canarytokens.org`, `canarytokens.net`), and detection for `file://`, `dns://`, `ms-officecmd://`, `ms-msdt:`, and `search-ms:` URIs.
- Modularized `scanners/remote_refs.py` into the `scanners/remote_refs/` package (`common.py`, `pdf.py`, `office.py`, `web.py`, `archives.py`, `specialized.py`).
- ODF macro (`odf_macro`), encryption (`odf_encrypt`), and `meta.xml` uniqueness diffing (`_diff_odf`).
- `make smoke-wheel` and `make test-cov` (`pytest-cov`) targets, wheel smoke check in `project-tests.yml`, SLSA build provenance attestation and CycloneDX SBOM generation in `publish.yml`, new `.github/workflows/security.yml` (CodeQL + Trivy fs scan), and migration of `docker-build.yml` to `psaintelligence/github-workflows-public`'s `container-publish.yml`.
- CLI input validation in `scan` / `stage`, safe `_severity_rank()` + empty-outdir warning in `report`, and 25+ new regression and end-to-end tests.

### Fixed
- `FilterEngine` empty-domain calibration bug that silently downgraded non-URL `active_url` findings (`pdfid` `/URI`, `/Launch`, `/XFA`, `/EmbeddedFile`) on multi-PDF dumps.
- `FilterEngine` in-place mutation of caller `Finding` objects, case-sensitive domain matching, and metadata allowlist/denylist scoping.
- `metadata.py` exact URL/FTP/UNC extraction (skipping `SourceFile`, `File:*`, `FormFields`) and extensionless PDF routing via `Bucket.PDF`.
- `c_html` / `c_email` trailing punctuation stripping (`url(...);`), duplicate-URL tag attribution, `width=0` / CSS-hidden tracking pixel detection, Thinkst canarytoken handling, and stale `tool="rg"` labels.
- `c_csv` `.tsv` delimiter support and `+`/`-`/`@` / case-insensitive `cmd|`/`powershell|`/`msexcel|` formula detection.
- `c_archive` clean relative `archive!/member` paths and real SHA-256 hashing.
- `embedded.py` skipping `pdfimages -all` on 2-line header-only output and skipping encrypted OOXML members.
- `stego.py` preventing false `HIGH` `steg_carrier` alerts on `pngcheck` timeouts.
- `uniqueness.py` ignoring failed `qpdf`/`mutool` runs, comparing the differing PNG pair, and removing empty `tmp/` dirs.
- Bounded OLE stream reads (`MAX_OLE_STREAM_BYTES = 20 MiB`), guaranteed `.close()` for `extract_msg` / `pylnk`, `tarfile` `filter="data"` capability detection, leading-space CSV formula neutralization in `write_csv`, and `shlex.quote()` in `scripts/dependency-package-resolver.py`.

## [0.2.1] - 2026-12-20
- Security/pipeline hardening, digest-pinned Hadolint-clean `Dockerfile`, `basedpyright`, Zensical docs migration, 40-char SHA-pinned workflows, and 14-day Dependabot cooldown.

## [0.2.0] - 2026-09-27
- Security/OPSEC hardening and pipeline correctness fixes.

## [0.1.4] - 2026-06-27
- Pinned Docker base image to `python:3.13` for bundled Didier Stevens script compatibility.

## [0.1.0] - 2026-06-26
- Initial public release of `canary-scan`.
