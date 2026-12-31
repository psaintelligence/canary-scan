# Supported File Types

`canary-scan` classifies files into buckets at the inventory stage and routes each file to the appropriate set of canary checks. The table below shows what is inspected for each file type.

## Detection Matrix

| Bucket | Extensions | Canary vectors checked |
|---|---|---|
| **PDF** | `.pdf` | `/URI`, `/Launch`, `/GoToR`, `/OpenAction`, `/AA`, `/JS`, `/JavaScript`, `/EmbeddedFile`, `/XFA`, `/AcroForm` (form fields), `/OCProperties` (watermarks), `/Sig` (signatures), `/Encrypt`, incremental updates, visual page diffing via `mutool` |
| **RTF** | `.rtf` | `\objdata`, `\objhtml`, `\objupdate`, OLE objects, hyperlinks |
| **OOXML** | `.docx` `.xlsx` `.pptx` `.docm` `.xlsm` `.pptm` `.vsdx` | External rels, oleObjects, activeX controls, VBA macros, customXml, metadata GUIDs, DDE/DDEAUTO, header/footer external links, content type injection, zip encryption check |
| **ODF** | `.odt` `.ods` `.odp` `.odg` `.odf` | External refs in `content.xml` / `styles.xml` / `meta.xml`, macro detection |
| **OLE** | `.doc` `.xls` `.ppt` `.msg` `.pub` `.hwp` | OLE streams, VBA macros, hyperlinks, `.msg` HTML body beacons, hyperlink streams, environment variable fingerprinting |
| **HTML** | `.html` `.htm` `.mht` `.mhtml` | Tracking pixels, `<script>`, `<iframe>`, CSS `url()`, `ping=` attributes, MHTML boundary `Content-Location` parsing |
| **Email** | `.eml` | Tracking pixels, read receipts, external image loads, routing header analysis |
| **Image** | `.jpg` `.jpeg` `.png` `.gif` `.bmp` `.tif` `.tiff` `.webp` `.svg` | EXIF/GPS/serial numbers, PNG structure and trailing chunks (`pngcheck`), SVG scripts, `href`, and XXE/DTD checks, steganography via `steghide`/`stegseek`, EXIF thumbnail visual mismatch, QR code remote URL detection |
| **CSV** | `.csv` `.tsv` | Formula injection: `=HYPERLINK`, `=WEBSERVICE`, `=IMPORTDATA`, `=IMPORTXML`, `=IMAGE` |
| **XML** | `.xml` `.xsd` `.xsl` | XXE general/parameter/`PUBLIC` entity references, XSLT `document()` calls, external DTD references |
| **Archive** | `.zip` `.tar` `.tar.gz` `.tgz` `.7z` `.rar` `.iso` `.cab` `.epub` `.chm` | Recursive member scanning (depth- and size-limited), zip-slip and symlink/hardlink/device validation |
| **Shortcut** | `.lnk` | Windows LNK shortcut target and UNC network path parsing via `liblnk-python` (handled in `remote-refs`) |
| **Specialised** | audio, video, fonts, DICOM, iWork, OneNote | Dedicated optional scanners (`fonttools`, `pydicom`, `mutagen`, `ffprobe`, `pyOneNote`, iWork plist/zip) + `exiftool` metadata (plus `.wav` for `steghide`); opt-in via `--enable-specialized` |

---

## Specialised file types

Specialised extensions are routed to dedicated format-specific scanners when `--enable-specialized` is enabled (missing optional Python libraries are skipped gracefully with a log message).

| File type | Python package / tool | What is checked |
|---|---|---|
| Fonts (`.ttf`, `.otf`, `.woff`, `.woff2`) | `fonttools` | Font name table entries, unique IDs (`nameID 3`), embedded URLs/canarytokens |
| DICOM (`.dcm`) | `pydicom` | Patient/device/institution PII tags, UID fingerprinting, URLs in string tags |
| Audio (`.mp3`, `.m4a`, `.flac`, `.wav`, `.aac`) | `mutagen` | ID3/metadata tags, `APIC`/`covr` embedded cover art, unique IDs (`.wav`/`.au` also checked by `steghide`) |
| Video (`.mp4`, `.mkv`, `.mov`, `.avi`, `.webm`) | `ffprobe` | Container/stream tags, encoder & GPS/location metadata, URLs |
| iWork (`.pages`, `.numbers`, `.key`) | stdlib `zipfile` | Bounded scan of `.xml`/`.plist`/`.iwa` members for remote URLs/canarytokens & encryption |
| OneNote (`.one`) | `pyOneNote` (optional) + raw | Embedded file listings (when `pyOneNote` is installed) plus bounded UTF-8/UTF-16LE URL/URI scan |

Install specialised deps:

```bash
pip install "canary-scan[specialized]"
```

---

## Adding new file types

To add support for a new file type:

1. Map the extension in `EXTENSION_BUCKETS` (and add a `Bucket` enum member if needed) in `canary_scan/lib/config.py`.
2. Add a MIME fallback rule in `canary_scan/lib/type_detect.py` if extensionless detection is desired.
3. Add a bucket handler under `canary_scan/scanners/remote_refs/` (and optionally `embedded.py` and `uniqueness.py`).

To add a whole new **pipeline stage**, register a subclass of `Stage` with `StageRegistry` in `canary_scan/lib/orchestrator.py`.

---

## Bundled third-party tools

`canary-scan` bundles verbatim, commit-pinned copies of Didier Stevens' tools from `DidierStevens/DidierStevensSuite` for air-gap-friendly operation:

| Tool | Purpose | License |
|---|---|---|
| `pdfid` | Scan PDF files for active elements and risky keywords | BSD 2-Clause |
| `pdf-parser` | Extract objects and analyse PDF structure | BSD 2-Clause |
| `rtfdump` | Analyse and dump elements of RTF files | BSD 2-Clause |

The bundled modules are invoked in-process via `canary_scan.lib.pdf_inspect` without requiring external installation. Provenance and commit pins are recorded in `src/canary_scan/bundled/VERSIONS.txt`.
