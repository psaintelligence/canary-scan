"""In-process wrappers around bundled Didier Stevens PDF/RTF analyzers.

Calling ``pdfid``, ``pdf_parser``, and ``rtfdump`` directly in Python avoids
spawning ~8–9 subprocesses per PDF and avoids ``pdf_parser``'s CLI-only
``TestPythonVersion()`` banner on Python 3.14+.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import sys
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from canary_scan.bundled import pdf_parser, pdfid, rtfdump  # type: ignore[import-untyped]

PDF_INSPECT_KEYWORDS: tuple[str, ...] = (
    "/URI",
    "/Launch",
    "/GoToR",
    "/AcroForm",
    "/OCProperties",
    "/OCG",
    "/Sig",
    "/FT",
)

# PDF form-field object values are tightly bounded by the next PDF token boundary.
_FORM_VAL_PATTERN = r"\s+(?:\((.*?)\)|<([^>]+)>|(\/[A-Za-z0-9_]+)|([^\s/><(]+))"
_T_RE = re.compile(r"/T" + _FORM_VAL_PATTERN)
_TU_RE = re.compile(r"/TU" + _FORM_VAL_PATTERN)
_V_RE = re.compile(r"/V" + _FORM_VAL_PATTERN)
_FT_RE = re.compile(r"/FT" + _FORM_VAL_PATTERN)


@dataclass
class PdfObjectInfo:
    obj_id: int
    version: int
    header: str
    raw_text: str
    keywords: set[str]


def pdfid_keyword_counts(path: str) -> dict[str, int]:
    """Run bundled ``pdfid.PDFiD`` in-process and return keyword counts."""
    try:
        doc = pdfid.PDFiD(path, False, False, False, False)
        if doc is None:
            return {}
        root = doc.documentElement
        if root is None:
            return {}
        if root.getAttribute("ErrorOccured") == "True" or root.getAttribute("IsPDF") != "True":
            return {}
        counts: dict[str, int] = {}
        for elem in doc.getElementsByTagName("Keyword"):
            name = elem.getAttribute("Name")
            raw_count = elem.getAttribute("Count")
            try:
                count = int(raw_count)
            except (TypeError, ValueError):
                continue
            if name:
                counts[name] = count
        return counts
    except Exception:
        return {}


def inspect_pdf_objects(
    path: str,
    keywords: tuple[str, ...] = PDF_INSPECT_KEYWORDS,
) -> list[PdfObjectInfo]:
    """Parse a PDF once via ``pdf_parser.cPDFParser`` and return matching objects/trailers."""
    matches: list[PdfObjectInfo] = []
    parser = None
    try:
        parser = pdf_parser.cPDFParser(path)
        while True:
            obj: Any = parser.GetObject()
            if obj is None:
                break
            if obj.type == pdf_parser.PDF_ELEMENT_INDIRECT_OBJECT:
                matched = {kw for kw in keywords if obj.Contains(kw)}
                if matched:
                    raw = pdf_parser.FormatOutput(obj.content, True)
                    raw_text = raw if isinstance(raw, str) else str(raw)
                    matches.append(
                        PdfObjectInfo(
                            obj_id=int(obj.id),
                            version=int(obj.version),
                            header=f"{obj.id} {obj.version}",
                            raw_text=raw_text,
                            keywords=matched,
                        )
                    )
            elif obj.type == pdf_parser.PDF_ELEMENT_TRAILER:
                trailer_keywords = (*keywords, "/Encrypt")
                matched = {kw for kw in trailer_keywords if obj.Contains(kw)}
                if matched:
                    raw = pdf_parser.FormatOutput(obj.content, True)
                    raw_text = raw if isinstance(raw, str) else str(raw)
                    matches.append(
                        PdfObjectInfo(
                            obj_id=-1,
                            version=0,
                            header="trailer",
                            raw_text=raw_text,
                            keywords=matched,
                        )
                    )
    except Exception:
        return matches
    finally:
        if parser is not None:
            infile = getattr(getattr(parser, "oPDFTokenizer", None), "infile", None)
            if infile is not None and hasattr(infile, "close"):
                with contextlib.suppress(OSError):
                    infile.close()
    return matches


def _first_group(match: re.Match[str] | None) -> str | None:
    if not match:
        return None
    return next((g for g in match.groups() if g is not None), None)


def extract_pdf_form_fields(path: str) -> list[dict[str, str]]:
    """Extract PDF interactive form fields (``/FT``) in-process via ``pdf_parser``."""
    form_fields: list[dict[str, str]] = []
    for obj in inspect_pdf_objects(path, keywords=("/FT",)):
        text = obj.raw_text
        ft_val = _first_group(_FT_RE.search(text))
        if not ft_val:
            continue
        field_info: dict[str, str] = {"obj": obj.header, "ft": ft_val}
        t_val = _first_group(_T_RE.search(text))
        tu_val = _first_group(_TU_RE.search(text))
        v_val = _first_group(_V_RE.search(text))
        if t_val is not None:
            field_info["t"] = t_val
        if tu_val is not None:
            field_info["tu"] = tu_val
        if v_val is not None:
            field_info["v"] = v_val
        form_fields.append(field_info)
    return form_fields


def inspect_rtf_objects(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Inspect RTF bytes in-process via bundled ``rtfdump`` and return embedded OLE items."""
    if not raw_bytes or not raw_bytes.lstrip().startswith(b"{"):
        return []
    old_limit = sys.getrecursionlimit()
    buf = io.StringIO()
    options = SimpleNamespace(
        objects=True,
        jsonoutput=True,
        filter="",
        ignore="",
        yara=None,
        verbose=False,
        recursionlimit=2000,
        select="",
        dump=False,
        hexdump=False,
        asciidump=False,
        asciidumprle=False,
        headtail=False,
        hexdecode=False,
        hexshift=False,
        cut="",
        info=False,
        extract=False,
        find=False,
        findcutexpression="[d0cf11e0]:",
        combinations=False,
        yarastrings=False,
        man=False,
    )
    try:
        with contextlib.redirect_stdout(buf):
            rtfdump.RTFSub(io.BytesIO(raw_bytes.lstrip()), "", None, options)
        output = buf.getvalue().strip()
        if not output:
            return []
        parsed = json.loads(output)
        if isinstance(parsed, dict):
            items = parsed.get("items", [])
            if isinstance(items, list):
                return [item for item in items if isinstance(item, dict)]
        elif isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
    except Exception:
        return []
    finally:
        with contextlib.suppress(Exception):
            sys.setrecursionlimit(old_limit)
    return []
