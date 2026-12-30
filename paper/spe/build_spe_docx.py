#!/usr/bin/env python3
"""Build the Software: Practice and Experience submission documents.

Inputs
  paper/spe/manuscript_spe_source.md   (markdown source with {{cite:key}} tokens)
  paper/spe/references_spe.json        (AMA reference strings keyed by citation key)
  paper/spe/figures/Figure1.png        (Figure 1, 300 dpi)

Outputs (in paper/spe/)
  manuscript_spe.md     numbered manuscript (citations resolved to [n], AMA reference list appended)
  manuscript_spe.docx   Word manuscript (A4, Times New Roman 11 pt, 2.54 cm margins)
  manuscript_spe.pdf    PDF rendering (A4, Liberation Serif 11 pt; page count measured with pypdf)

Usage:  python paper/spe/build_spe_docx.py
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SPE_DIR = Path(__file__).resolve().parent
FIG = SPE_DIR / "figures" / "Figure1.png"

CITE_RE = re.compile(r"\{\{cite:([a-zA-Z0-9_,\-\s]+)\}\}")


# --------------------------------------------------------------------------
# citation resolution
# --------------------------------------------------------------------------
def compress(nums: list[int]) -> str:
    nums = sorted(set(nums))
    parts: list[str] = []
    i = 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        if j - i >= 2:
            parts.append(f"{nums[i]}–{nums[j]}")
        else:
            parts.extend(str(n) for n in nums[i:j + 1])
        i = j + 1
    return "[" + ",".join(parts) + "]"


def resolve_citations(md: str, refs: dict[str, str]) -> tuple[str, list[str]]:
    order: list[str] = []
    missing: set[str] = set()

    def repl(m: re.Match) -> str:
        keys = [k.strip() for k in m.group(1).split(",") if k.strip()]
        nums = []
        for k in keys:
            if k not in refs:
                missing.add(k)
                continue
            if k not in order:
                order.append(k)
            nums.append(order.index(k) + 1)
        return compress(nums)

    out = CITE_RE.sub(repl, md)
    if missing:
        raise KeyError(f"unknown citation keys: {sorted(missing)}")
    return out, order


def build_numbered_markdown() -> tuple[str, list[str]]:
    src = (SPE_DIR / "manuscript_spe_source.md").read_text(encoding="utf-8")
    refs = json.loads((SPE_DIR / "references_spe.json").read_text(encoding="utf-8"))["refs"]
    md, order = resolve_citations(src, refs)
    used = {k for k in order}
    ref_block = "\n\n".join(f"[{i + 1}] {refs[k]}" for i, k in enumerate(order))
    if "<!--REFERENCES-->" not in md:
        raise RuntimeError("missing <!--REFERENCES--> marker")
    md = md.replace("<!--REFERENCES-->", ref_block)
    (SPE_DIR / "manuscript_spe.md").write_text(md, encoding="utf-8")
    return md, order


# --------------------------------------------------------------------------
# shared markdown helpers
# --------------------------------------------------------------------------
INLINE_RE = re.compile(r"(\*\*.+?\*\*|`[^`]+?`|\*[^*\n]+?\*)")


def parse_blocks(md: str):
    """Yield (kind, payload) blocks: heading1..4, para, bullet, numbered, quote, table, image."""
    lines = md.splitlines()
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        s = line.strip()
        if not s:
            i += 1
            continue
        if s.startswith("#### "):
            yield ("h4", s[5:].strip()); i += 1; continue
        if s.startswith("### "):
            yield ("h3", s[4:].strip()); i += 1; continue
        if s.startswith("## "):
            yield ("h2", s[3:].strip()); i += 1; continue
        if s.startswith("# "):
            yield ("h1", s[2:].strip()); i += 1; continue
        if s.startswith(">"):
            buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip().lstrip(">").strip())
                i += 1
            yield ("quote", " ".join(buf))
            continue
        if s.startswith("|"):
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(lines[i].strip())
                i += 1
            yield ("table", rows)
            continue
        if s.startswith("!["):
            m = re.match(r"^!\[(.*)\]\((.+)\)$", s)
            yield ("image", (m.group(1), m.group(2)))
            i += 1
            continue
        if s.startswith("- "):
            yield ("bullet", s[2:].strip()); i += 1; continue
        m = re.match(r"^(\d+)\.\s+(.*)$", s)
        if m:
            yield ("numbered", (m.group(1), m.group(2).strip())); i += 1; continue
        # paragraph: join until blank line or block start
        buf = [s]
        i += 1
        while i < n:
            t = lines[i].strip()
            if (not t or t.startswith("#") or t.startswith("|") or t.startswith(">")
                    or t.startswith("- ") or t.startswith("![")
                    or re.match(r"^\d+\.\s+", t)):
                break
            buf.append(t)
            i += 1
        yield ("para", " ".join(buf))


def split_table(rows: list[str]) -> list[list[str]]:
    out = []
    for idx, r in enumerate(rows):
        cells = [c.strip() for c in r.strip().strip("|").split("|")]
        if idx == 1 and all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
            continue
        out.append(cells)
    return out


# --------------------------------------------------------------------------
# DOCX
# --------------------------------------------------------------------------
def build_docx(md: str, out_path: Path) -> None:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt

    doc = Document()
    sec = doc.sections[0]
    sec.page_width = Cm(21.0)
    sec.page_height = Cm(29.7)
    for attr in ("top_margin", "bottom_margin", "left_margin", "right_margin"):
        setattr(sec, attr, Cm(2.54))

    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(11)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
    pf = normal.paragraph_format
    pf.space_after = Pt(4)
    pf.line_spacing = 1.0

    for name, size in (("Heading 1", 14), ("Heading 2", 12), ("Heading 3", 11)):
        st = doc.styles[name]
        st.font.name = "Times New Roman"
        st.font.size = Pt(size)
        st.font.color.rgb = None
        st.paragraph_format.space_before = Pt(10 if name == "Heading 1" else 8)
        st.paragraph_format.space_after = Pt(4)

    def add_runs(p, text: str, size: float | None = None, bold: bool = False):
        for tok in INLINE_RE.split(text):
            if not tok:
                continue
            if tok.startswith("**") and tok.endswith("**") and len(tok) > 4:
                r = p.add_run(tok[2:-2]); r.bold = True
            elif tok.startswith("`") and tok.endswith("`") and len(tok) > 2:
                r = p.add_run(tok[1:-1]); r.font.name = "Consolas"
                r._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
                r.font.size = Pt((size or 11) - 1.5)
            elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
                r = p.add_run(tok[1:-1]); r.italic = True
            else:
                r = p.add_run(tok)
            if size:
                if not (tok.startswith("`") and tok.endswith("`")):
                    r.font.size = Pt(size)
            if bold:
                r.bold = True
        return p

    table_count = 0

    def add_table(rows: list[list[str]]):
        nonlocal table_count
        data = split_table(rows)
        if not data:
            return
        ncol = max(len(r) for r in data)
        t = doc.add_table(rows=len(data), cols=ncol)
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        for ri, row in enumerate(data):
            for ci in range(ncol):
                cell = t.cell(ri, ci)
                cell.text = ""
                p = cell.paragraphs[0]
                p.paragraph_format.space_after = Pt(1)
                p.paragraph_format.line_spacing = 1.0
                txt = row[ci] if ci < len(row) else ""
                add_runs(p, txt, size=7.5, bold=(ri == 0))
        table_count += 1
        # add a small spacer paragraph
        sp = doc.add_paragraph()
        sp.paragraph_format.space_after = Pt(2)

    first_heading = True
    for kind, payload in parse_blocks(md):
        if kind == "h1":
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            r = p.add_run(payload); r.bold = True; r.font.size = Pt(16)
            p.paragraph_format.space_after = Pt(10)
            first_heading = False
        elif kind == "h2":
            doc.add_heading(payload, level=1)
        elif kind == "h3":
            doc.add_heading(payload, level=2)
        elif kind == "h4":
            doc.add_heading(payload, level=3)
        elif kind == "quote":
            p = doc.add_paragraph()
            add_runs(p, payload, size=9.5)
            for r in p.runs:
                r.italic = True
            p.paragraph_format.left_indent = Cm(0.5)
        elif kind == "para":
            p = doc.add_paragraph()
            add_runs(p, payload)
            if payload.startswith("**Table ") or payload.startswith("**Figure "):
                p.paragraph_format.keep_with_next = True
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            else:
                p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        elif kind == "bullet":
            p = doc.add_paragraph(style="List Bullet")
            add_runs(p, payload)
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        elif kind == "numbered":
            num, txt = payload
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.75)
            p.paragraph_format.first_line_indent = Cm(-0.75)
            r = p.add_run(f"{num}. "); r.bold = True
            add_runs(p, txt)
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        elif kind == "table":
            add_table(payload)
        elif kind == "image":
            alt, rel = payload
            if (SPE_DIR / rel).is_file():
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p.add_run().add_picture(str(SPE_DIR / rel), width=Cm(16.5))
            else:
                raise FileNotFoundError(rel)
        # references paragraphs start with "[n] " → hanging indent
        if kind == "para" and re.match(r"^\[\d+\] ", payload):
            last = doc.paragraphs[-1]
            last.paragraph_format.left_indent = Cm(0.75)
            last.paragraph_format.first_line_indent = Cm(-0.75)
            last.alignment = WD_ALIGN_PARAGRAPH.LEFT

    # page numbers in footer
    footer = sec.footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = fp.add_run()
    for tag, text in (("begin", None), (None, "PAGE"), ("end", None)):
        if tag:
            fld = OxmlElement("w:fldChar"); fld.set(qn("w:fldCharType"), tag); run._r.append(fld)
        else:
            it = OxmlElement("w:instrText"); it.set(qn("xml:space"), "preserve"); it.text = text
            run._r.append(it)

    doc.core_properties.title = md.splitlines()[0].lstrip("# ").strip()
    doc.core_properties.author = "Jongjae Lee"
    doc.save(str(out_path))


# --------------------------------------------------------------------------
# PDF (reportlab)
# --------------------------------------------------------------------------
def build_pdf(md: str, out_path: Path) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_JUSTIFY, TA_LEFT, TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph,
                                    SimpleDocTemplate, Spacer, Table, TableStyle)

    lib = "/usr/share/fonts/truetype/liberation/"
    pdfmetrics.registerFont(TTFont("LibSerif", lib + "LiberationSerif-Regular.ttf"))
    pdfmetrics.registerFont(TTFont("LibSerif-Bold", lib + "LiberationSerif-Bold.ttf"))
    pdfmetrics.registerFont(TTFont("LibSerif-Italic", lib + "LiberationSerif-Italic.ttf"))
    pdfmetrics.registerFont(TTFont("LibSerif-BoldItalic", lib + "LiberationSerif-BoldItalic.ttf"))
    pdfmetrics.registerFont(TTFont("LibMono", lib + "LiberationMono-Regular.ttf"))
    pdfmetrics.registerFontFamily("LibSerif", normal="LibSerif", bold="LibSerif-Bold",
                                  italic="LibSerif-Italic", boldItalic="LibSerif-BoldItalic")
    pdfmetrics.registerFontFamily("LibMono", normal="LibMono", bold="LibMono",
                                  italic="LibMono", boldItalic="LibMono")

    st = {
        "title": ParagraphStyle("t", fontName="LibSerif-Bold", fontSize=15.5, leading=19, spaceAfter=10),
        "h2": ParagraphStyle("h2", fontName="LibSerif-Bold", fontSize=13, leading=16,
                             spaceBefore=12, spaceAfter=5),
        "h3": ParagraphStyle("h3", fontName="LibSerif-Bold", fontSize=11.5, leading=14,
                             spaceBefore=9, spaceAfter=4),
        "h4": ParagraphStyle("h4", fontName="LibSerif-BoldItalic", fontSize=11, leading=13.5,
                             spaceBefore=7, spaceAfter=3),
        "body": ParagraphStyle("b", fontName="LibSerif", fontSize=10.6, leading=13.6,
                               alignment=TA_JUSTIFY, spaceAfter=5),
        "quote": ParagraphStyle("q", fontName="LibSerif-Italic", fontSize=9.2, leading=11.5,
                                leftIndent=12, spaceAfter=6),
        "bullet": ParagraphStyle("bu", fontName="LibSerif", fontSize=10.6, leading=13.6,
                                 leftIndent=16, bulletIndent=5, alignment=TA_JUSTIFY, spaceAfter=4),
        "num": ParagraphStyle("nu", fontName="LibSerif", fontSize=10.6, leading=13.6,
                              leftIndent=20, firstLineIndent=-20, alignment=TA_JUSTIFY, spaceAfter=4),
        "ref": ParagraphStyle("ref", fontName="LibSerif", fontSize=9.4, leading=11.5,
                              leftIndent=18, firstLineIndent=-18, spaceAfter=2.5),
        "cell": ParagraphStyle("c", fontName="LibSerif", fontSize=7.4, leading=9.0),
        "cellh": ParagraphStyle("ch", fontName="LibSerif-Bold", fontSize=7.4, leading=9.0),
    }

    def esc(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def inline(s: str) -> str:
        s = esc(s)
        out = []
        for tok in INLINE_RE.split(s):
            if not tok:
                continue
            if tok.startswith("**") and tok.endswith("**") and len(tok) > 4:
                out.append("<b>" + tok[2:-2] + "</b>")
            elif tok.startswith("`") and tok.endswith("`") and len(tok) > 2:
                out.append('<font face="LibMono" size="8.6">' + tok[1:-1] + "</font>")
            elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
                out.append("<i>" + tok[1:-1] + "</i>")
            else:
                out.append(tok)
        return "".join(out)

    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=2.54 * cm, rightMargin=2.54 * cm,
                            topMargin=2.2 * cm, bottomMargin=2.2 * cm,
                            title=md.splitlines()[0].lstrip("# ").strip(), author="Jongjae Lee")
    W = A4[0] - 2 * 2.54 * cm
    story = []
    for kind, payload in parse_blocks(md):
        if kind == "h1":
            story.append(Paragraph(inline(payload), st["title"]))
        elif kind == "h2":
            story.append(Paragraph(inline(payload), st["h2"]))
        elif kind == "h3":
            story.append(Paragraph(inline(payload), st["h3"]))
        elif kind == "h4":
            story.append(Paragraph(inline(payload), st["h4"]))
        elif kind == "quote":
            story.append(Paragraph(inline(payload), st["quote"]))
        elif kind == "para":
            if re.match(r"^\[\d+\] ", payload):
                story.append(Paragraph(inline(payload), st["ref"]))
            else:
                story.append(Paragraph(inline(payload), st["body"]))
        elif kind == "bullet":
            story.append(Paragraph(inline(payload), st["bullet"], bulletText="•"))
        elif kind == "numbered":
            num, txt = payload
            story.append(Paragraph(f"{num}. {inline(txt)}", st["num"]))
        elif kind == "image":
            alt, rel = payload
            img_path = SPE_DIR / rel
            from PIL import Image as PILImage
            iw, ih = PILImage.open(img_path).size
            w = W
            h = w * ih / iw
            story.append(Spacer(1, 4))
            story.append(Image(str(img_path), width=w, height=h))
            story.append(Spacer(1, 2))
        elif kind == "table":
            data = split_table(payload)
            if not data:
                continue
            ncol = max(len(r) for r in data)
            rows = []
            for ri, row in enumerate(data):
                cells = []
                for ci in range(ncol):
                    txt = row[ci] if ci < len(row) else ""
                    sty = st["cellh"] if ri == 0 else st["cell"]
                    cells.append(Paragraph(inline(txt), sty))
                rows.append(cells)
            # column widths: proportional to max content length, bounded
            lens = [0] * ncol
            for row in data:
                for ci in range(min(ncol, len(row))):
                    lens[ci] = max(lens[ci], len(re.sub(r"[*`]", "", row[ci])))
            lens = [max(12, min(v, 48)) for v in lens]
            total = float(sum(lens))
            shares = [max(v / total, 0.11) for v in lens]
            ssum = sum(shares)
            widths = [W * s / ssum for s in shares]
            tbl = Table(rows, colWidths=widths, repeatRows=1)
            tbl.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#8894a0")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e6ecf2")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 2.5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2.5),
                ("TOPPADDING", (0, 0), (-1, -1), 1.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
            ]))
            story.append(tbl)
            story.append(Spacer(1, 6))

    def footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("LibSerif", 9)
        canvas.drawCentredString(A4[0] / 2, 1.2 * cm, str(doc_.page))
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)


def main() -> int:
    md, order = build_numbered_markdown()
    build_docx(md, SPE_DIR / "manuscript_spe.docx")
    build_pdf(md, SPE_DIR / "manuscript_spe.pdf")
    for name in ("cover_letter_spe", "declarations_spe"):
        src = SPE_DIR / f"{name}.md"
        if src.is_file():
            build_docx(src.read_text(encoding="utf-8"), SPE_DIR / f"{name}.docx")
    from pypdf import PdfReader
    pages = len(PdfReader(str(SPE_DIR / "manuscript_spe.pdf")).pages)
    print(f"references: {len(order)}")
    print(f"manuscript_spe.md / .docx / .pdf written; PDF pages = {pages}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
