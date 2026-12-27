#!/usr/bin/env python3
"""Build the supporting Information Systems submission DOCX files from Markdown.

Sources (same directory):
    highlights_is.md    -> out/highlights_is.docx
    cover_letter_is.md  -> out/cover_letter_is.docx
    declarations_is.md  -> out/declarations_is.docx

The manuscript itself is built by build_docx.py
(--src manuscript_is.md --out out/manuscript_is.docx).

Requirements: pandoc (>= 3.x; found via PANDOC env, PATH, or the workspace
copy) and python-docx.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
FONT = "Times New Roman"
BODY_PT = 11
TITLE_PT = 14


def find_pandoc() -> str:
    for c in (os.environ.get("PANDOC"), shutil.which("pandoc"),
              "/workspace/.tmp_pandoc/pandoc-3.1.3/bin/pandoc",
              "/workspace/.tmp_pandoc/pandoc-3.1.3/pandoc"):
        if c and Path(c).is_file():
            return c
    raise FileNotFoundError("pandoc not found")


def set_style_font(style, size_pt: float | None = None, bold: bool | None = None) -> None:
    style.font.name = FONT
    style.font.color.rgb = RGBColor(0, 0, 0)
    if size_pt is not None:
        style.font.size = Pt(size_pt)
    if bold is not None:
        style.font.bold = bold
    rpr = style.element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rfonts.set(qn(attr), FONT)
    for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
        rfonts.attrib.pop(qn(attr), None)


def preprocess_cover(text: str) -> str:
    """Turn consecutive plain lines (address block, signature block) into hard
    line breaks so pandoc does not join them into one paragraph."""
    lines = text.replace("\r\n", "\n").split("\n")
    if lines and lines[0].startswith("# "):
        lines = lines[1:]
    out: list[str] = []
    for line in lines:
        if line.strip() == "" or line.startswith("- "):
            out.append(line)
        elif out and out[-1].strip() != "" and not out[-1].startswith("- "):
            out[-1] = out[-1] + "\\"
            out.append(line)
        else:
            out.append(line)
    return "\n".join(out).strip() + "\n"


def pandoc(md_text: str, out: Path) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as f:
        f.write(md_text)
        md_path = f.name
    try:
        env = dict(os.environ, SOURCE_DATE_EPOCH="1798387200")
        subprocess.run([find_pandoc(), "-f", "markdown", "-t", "docx", "-o", str(out), md_path],
                       check=True, env=env)
    finally:
        os.unlink(md_path)


def format_document(path: Path, title: str, subject: str) -> None:
    doc = Document(str(path))
    cp = doc.core_properties
    cp.title = title
    cp.author = "Jongjae Lee"
    cp.last_modified_by = "Jongjae Lee"
    cp.subject = subject
    cp.comments = ""
    cp.keywords = ""
    cp.category = "Research article"
    for style in doc.styles:
        if style.type != 1:  # paragraph styles only
            continue
        name = style.name
        if name == "Heading 1":
            set_style_font(style, TITLE_PT, bold=True)
            style.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            style.paragraph_format.space_before = Pt(0)
            style.paragraph_format.space_after = Pt(12)
        elif name in ("Verbatim Char", "Source Code"):
            continue
        else:
            set_style_font(style, BODY_PT)
    for name in ("Normal", "Body Text", "First Paragraph", "Compact"):
        if name in [s.name for s in doc.styles]:
            st = doc.styles[name]
            set_style_font(st, BODY_PT)
            st.paragraph_format.space_before = Pt(0)
            st.paragraph_format.space_after = Pt(8)
            st.paragraph_format.line_spacing = 1.15
    for section in doc.sections:
        section.page_width = Cm(21.0)
        section.page_height = Cm(29.7)
        section.left_margin = Cm(2.2)
        section.right_margin = Cm(2.2)
        section.top_margin = Cm(2.2)
        section.bottom_margin = Cm(2.2)
    doc.save(str(path))


def build(name: str, md_text: str, title: str, subject: str) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / name
    pandoc(md_text, out)
    format_document(out, title, subject)
    return out


def main() -> int:
    hl = (HERE / "highlights_is.md").read_text(encoding="utf-8")
    cover = preprocess_cover((HERE / "cover_letter_is.md").read_text(encoding="utf-8"))
    decl = (HERE / "declarations_is.md").read_text(encoding="utf-8")
    for out in (
        build("highlights_is.docx", hl,
              "Highlights - Guarded, auditable key transition for live databases",
              "Highlights for Information Systems (IS)"),
        build("cover_letter_is.docx", cover,
              "Cover letter - Information Systems submission",
              "Cover letter for Information Systems (IS)"),
        build("declarations_is.docx", decl,
              "Declarations - Guarded, auditable key transition for live databases",
              "Declarations for Information Systems (IS)"),
    ):
        print("wrote", out, out.stat().st_size)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
