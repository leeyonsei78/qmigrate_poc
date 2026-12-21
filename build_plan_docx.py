#!/usr/bin/env python3
"""Build PQC_전환_사업계획서.docx from the markdown master (python-docx).

Usage:
    python3 build_plan_docx.py [src.md] [out.docx]

Supports the subset of Markdown used in the plan: ATX headings, pipe tables,
bullets, numbered lists, blockquotes, fenced code blocks, horizontal rules and
inline **bold** / `code` / *italic*.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = Path(__file__).resolve().parent
SRC = HERE / "PQC_전환_사업계획서.md"
OUT = HERE / "PQC_전환_사업계획서.docx"

BODY_FONT = "맑은 고딕"
MONO_FONT = "Consolas"
ACCENT = RGBColor(0x1F, 0x3A, 0x5F)
GRAY = RGBColor(0x59, 0x59, 0x59)
TABLE_HEADER_FILL = "1F3A5F"
CODE_FILL = "F2F2F2"
QUOTE_FILL = "EEF3F8"


# ---------------------------------------------------------------------------
# low-level helpers
# ---------------------------------------------------------------------------
def set_font(run, size=10.0, bold=False, italic=False, color=None, mono=False):
    name = MONO_FONT if mono else BODY_FONT
    run.font.name = name
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    if color is not None:
        run.font.color.rgb = color
    rPr = run._element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        rFonts.set(qn(attr), name)


def shade(el, fill):
    tcPr = el._tc.get_or_add_tcPr() if hasattr(el, "_tc") else el._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tcPr.append(shd)


def keep_with_next(p):
    p.paragraph_format.keep_with_next = True


def set_cell_margins(table, top=40, bottom=40, left=80, right=80):
    tblPr = table._tbl.tblPr
    mar = OxmlElement("w:tblCellMar")
    for tag, val in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        el = OxmlElement(f"w:{tag}")
        el.set(qn("w:w"), str(val))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tblPr.append(mar)


def repeat_header(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    trPr.append(el)


INLINE_RE = re.compile(r"(\*\*.+?\*\*|`[^`]+?`|\*[^*]+?\*)")


def add_inline(paragraph, text, size=10.0, color=None, base_bold=False, mono=False):
    """Add text with **bold**, `code`, *italic* inline formatting."""
    for chunk in INLINE_RE.split(text):
        if not chunk:
            continue
        if chunk.startswith("**") and chunk.endswith("**") and len(chunk) > 4:
            run = paragraph.add_run(chunk[2:-2].replace("`", ""))
            set_font(run, size, bold=True, color=color, mono=mono)
        elif chunk.startswith("`") and chunk.endswith("`") and len(chunk) > 2:
            run = paragraph.add_run(chunk[1:-1])
            set_font(run, size - 0.5, bold=base_bold, color=RGBColor(0x8B, 0x1A, 0x1A), mono=True)
        elif chunk.startswith("*") and chunk.endswith("*") and len(chunk) > 2:
            run = paragraph.add_run(chunk[1:-1])
            set_font(run, size, italic=True, color=color, mono=mono)
        else:
            run = paragraph.add_run(chunk)
            set_font(run, size, bold=base_bold, color=color, mono=mono)


def add_rule(doc):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(6)
    pPr = p._p.get_or_add_pPr()
    pbdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "6")
    bottom.set(qn("w:space"), "1")
    bottom.set(qn("w:color"), "BFBFBF")
    pbdr.append(bottom)
    pPr.append(pbdr)


# ---------------------------------------------------------------------------
# markdown block parsing
# ---------------------------------------------------------------------------
def is_table_row(line: str) -> bool:
    s = line.strip()
    return s.startswith("|") and s.endswith("|") and s.count("|") >= 2


def split_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def is_separator(line: str) -> bool:
    s = line.strip()
    return bool(re.fullmatch(r"\|[\s:|-]+\|", s)) and "-" in s


def add_table(doc, rows: list[list[str]]):
    header, body = rows[0], rows[1:]
    ncols = len(header)
    table = doc.add_table(rows=1, cols=ncols)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    set_cell_margins(table)

    hdr = table.rows[0]
    repeat_header(hdr)
    for i, text in enumerate(header):
        cell = hdr.cells[i]
        cell.text = ""
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(1)
        p.paragraph_format.space_after = Pt(1)
        add_inline(p, text.replace("<br>", " "), size=8.5, color=RGBColor(0xFF, 0xFF, 0xFF), base_bold=True)
        shade(cell, TABLE_HEADER_FILL)

    for r in body:
        cells = table.add_row().cells
        for i in range(ncols):
            text = r[i] if i < len(r) else ""
            cell = cells[i]
            cell.text = ""
            parts = text.split("<br>")
            for j, part in enumerate(parts):
                p = cell.paragraphs[0] if j == 0 else cell.add_paragraph()
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.05
                if re.fullmatch(r"[-+]?\d[\d,.\u00b1%~]*", part.strip()) or part.strip() in ("✅", "❌", "△", "—", "-"):
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                add_inline(p, part.strip(), size=8.5)

    # spacer after table
    gap = doc.add_paragraph()
    gap.paragraph_format.space_before = Pt(0)
    gap.paragraph_format.space_after = Pt(0)
    for run in gap.runs:
        run.font.size = Pt(4)


def add_code_block(doc, lines: list[str]):
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = table.rows[0].cells[0]
    shade(cell, CODE_FILL)
    cell.text = ""
    for i, line in enumerate(lines):
        p = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.line_spacing = 1.0
        run = p.add_run(line if line else " ")
        set_font(run, 8.0, mono=True)
    gap = doc.add_paragraph()
    gap.paragraph_format.space_after = Pt(0)


def add_quote(doc, lines: list[str]):
    table = doc.add_table(rows=1, cols=1)
    cell = table.rows[0].cells[0]
    shade(cell, QUOTE_FILL)
    cell.text = ""
    first = True
    for line in lines:
        p = cell.paragraphs[0] if first else cell.add_paragraph()
        first = False
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.line_spacing = 1.15
        add_inline(p, line, size=9.0, color=RGBColor(0x20, 0x30, 0x45))
    gap = doc.add_paragraph()
    gap.paragraph_format.space_after = Pt(0)


def add_list_item(doc, text: str, level: int, numbered: bool, size=10.0, number: int | None = None):
    if numbered:
        p = doc.add_paragraph()
        prefix = f"{number or 1}. "
        p.paragraph_format.left_indent = Cm(0.62 + 0.55 * level)
        p.paragraph_format.first_line_indent = Cm(-0.62)
        run = p.add_run(prefix)
        set_font(run, size, bold=True, color=RGBColor(0x1F, 0x3A, 0x5F))
    else:
        try:
            p = doc.add_paragraph(style="List Bullet")
        except KeyError:
            p = doc.add_paragraph()
            text = "• " + text
        if level:
            p.paragraph_format.left_indent = Cm(0.62 + 0.55 * level)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.line_spacing = 1.2
    add_inline(p, text, size=size)


# ---------------------------------------------------------------------------
# main build
# ---------------------------------------------------------------------------
SCHEMA_ORDER = {
    "pPr": [
        "pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr", "widowControl",
        "numPr", "suppressLineNumbers", "pBdr", "shd", "tabs", "suppressAutoHyphens",
        "kinsoku", "wordWrap", "overflowPunct", "topLinePunct", "autoSpaceDE", "autoSpaceDN",
        "bidi", "adjustRightInd", "snapToGrid", "spacing", "ind", "contextualSpacing",
        "mirrorIndents", "suppressOverlap", "jc", "textDirection", "textAlignment",
        "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr", "sectPr", "pPrChange",
    ],
    "tblPr": [
        "tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize",
        "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders", "shd",
        "tblLayout", "tblCellMar", "tblLook", "tblCaption", "tblDescription", "tblPrChange",
    ],
    "trPr": [
        "cnfStyle", "divId", "gridBefore", "gridAfter", "wBefore", "wAfter", "cantSplit",
        "trHeight", "tblHeader", "tblCellSpacing", "jc", "hidden", "ins", "del", "trPrChange",
    ],
    "tcPr": [
        "cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd", "noWrap",
        "tcMar", "textDirection", "tcFitText", "vAlign", "hideMark", "headers", "cellIns",
        "cellDel", "cellMerge", "tcPrChange",
    ],
    "rPr": [
        "rStyle", "rFonts", "b", "bCs", "i", "iCs", "caps", "smallCaps", "strike", "dstrike",
        "outline", "shadow", "emboss", "imprint", "noProof", "snapToGrid", "vanish",
        "webHidden", "color", "spacing", "w", "kern", "position", "sz", "szCs", "highlight",
        "u", "effect", "bdr", "shd", "fitText", "vertAlign", "rtl", "cs", "em", "lang",
        "eastAsianLayout", "specVanish", "oMath",
    ],
}

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def normalize_xml_order(doc):
    """Re-sort children of pPr/tblPr/trPr/tcPr/rPr to the OOXML schema order."""
    body = doc.element.body
    for parent_tag, order in SCHEMA_ORDER.items():
        index = {name: i for i, name in enumerate(order)}
        for el in body.iter(f"{{{W_NS}}}{parent_tag}"):
            children = list(el)
            if not children:
                continue
            children.sort(key=lambda c: index.get(c.tag.split("}")[-1], len(order)))
            for child in children:
                el.remove(child)
            for child in children:
                el.append(child)
    # headers / footers
    for sec in doc.sections:
        for part in (sec.header, sec.footer):
            for parent_tag, order in SCHEMA_ORDER.items():
                index = {name: i for i, name in enumerate(order)}
                for el in part._element.iter(f"{{{W_NS}}}{parent_tag}"):
                    children = list(el)
                    if not children:
                        continue
                    children.sort(key=lambda c: index.get(c.tag.split("}")[-1], len(order)))
                    for child in children:
                        el.remove(child)
                    for child in children:
                        el.append(child)


def build(src: Path, out: Path) -> None:
    md_lines = src.read_text(encoding="utf-8").splitlines()

    doc = Document()

    # page setup: A4, comfortable margins
    sec = doc.sections[0]
    sec.page_width = Cm(21.0)
    sec.page_height = Cm(29.7)
    sec.top_margin = Cm(2.2)
    sec.bottom_margin = Cm(2.0)
    sec.left_margin = Cm(2.2)
    sec.right_margin = Cm(2.2)

    # base style
    normal = doc.styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(10)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    normal.paragraph_format.line_spacing = 1.25
    normal.paragraph_format.space_after = Pt(4)

    for name, size, color, bold in (
        ("Heading 1", 17, ACCENT, True),
        ("Heading 2", 13.5, ACCENT, True),
        ("Heading 3", 11.5, RGBColor(0x2F, 0x4F, 0x6F), True),
        ("Heading 4", 10.5, RGBColor(0x2F, 0x4F, 0x6F), True),
    ):
        st = doc.styles[name]
        st.font.name = BODY_FONT
        st.font.size = Pt(size)
        st.font.bold = bold
        st.font.color.rgb = color
        st.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
        st.paragraph_format.space_before = Pt(14 if name == "Heading 1" else 10)
        st.paragraph_format.space_after = Pt(6 if name == "Heading 1" else 4)
        st.paragraph_format.keep_with_next = True

    # footer with page numbers
    footer_p = sec.footer.paragraphs[0]
    footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = footer_p.add_run("Q-Migrate(PQC-Migration Suite) 사업계획서 v1.2  ·  ")
    set_font(run, 8, color=GRAY)
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run2 = footer_p.add_run()
    set_font(run2, 8, color=GRAY)
    run2._r.append(fld_begin)
    run2._r.append(instr)
    run2._r.append(fld_end)

    # cover page
    for _ in range(2):
        doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("Q-Migrate (PQC-Migration Suite)")
    set_font(run, 26, bold=True, color=ACCENT)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("사업계획서")
    set_font(run, 20, bold=True, color=ACCENT)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(18)
    run = p.add_run("폐쇄망 우선 양자내성암호 전환 원스톱 스위트")
    set_font(run, 12.5, color=RGBColor(0x33, 0x33, 0x33))
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("진단(CBOM) · 우선순위(WSPT·Mosca) · 무중단 전환 · 복호화 검증 · 감사 증적")
    set_font(run, 10.5, color=GRAY)

    for _ in range(3):
        doc.add_paragraph()

    cover_tbl = doc.add_table(rows=6, cols=2)
    cover_tbl.style = "Table Grid"
    cover_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cover_rows = [
        ("문서명", "Q-Migrate(PQC-Migration Suite) 사업계획서"),
        ("버전 / 기준일", "v1.2 / 2026-12-21"),
        ("작성자", "이종재 (가칭 대표)"),
        ("문서 성격", "내부 사업계획서 + 정부 지원과제 대응 구조 통합본"),
        ("근거 자산", "PoC 프로그램·실측(work/pqc_migration/poc), SCIE 투고 2편, 《IT와 법 연구》 입법 초고 v8"),
        ("보안 등급", "대외비 — 대외 배포 금지"),
    ]
    for i, (k, v) in enumerate(cover_rows):
        c0, c1 = cover_tbl.rows[i].cells
        c0.text = ""
        c1.text = ""
        p0 = c0.paragraphs[0]
        add_inline(p0, k, size=9, base_bold=True)
        shade(c0, "EEF3F8")
        add_inline(c1.paragraphs[0], v, size=9)

    for _ in range(3):
        doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("※ 본 문서의 시장 규모·단가·매출·지원금은 가정에 기반한 목표/추정치이며, 실측 수치는 PoC 실행 산출물(experiment_results.md)에서만 인용했습니다.")
    set_font(run, 8.5, color=GRAY, italic=True)

    doc.add_page_break()

    # ---------------- table of contents (manual, from markdown headings) ----------------
    p = doc.add_paragraph()
    run = p.add_run("목 차")
    set_font(run, 18, bold=True, color=ACCENT)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(14)

    toc_entries = []
    in_code = False
    for ln in md_lines:
        s = ln.strip()
        if s.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        mh = re.match(r"^(#{2,3})\s+(.*)$", s)
        if mh:
            toc_entries.append((len(mh.group(1)), mh.group(2).replace("**", "").replace("`", "")))

    for lvl, title in toc_entries:
        tp = doc.add_paragraph()
        tp.paragraph_format.space_before = Pt(6 if lvl == 2 else 0)
        tp.paragraph_format.space_after = Pt(1)
        tp.paragraph_format.left_indent = Cm(0 if lvl == 2 else 0.8)
        tr = tp.add_run(title)
        set_font(tr, 11 if lvl == 2 else 9.5, bold=(lvl == 2),
                 color=ACCENT if lvl == 2 else RGBColor(0x40, 0x40, 0x40))

    doc.add_page_break()

    # ---------------- body ----------------
    i = 0
    n = len(md_lines)
    num_counter = 0
    while i < n:
        line = md_lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        # fenced code
        if stripped.startswith("```"):
            i += 1
            block = []
            while i < n and not md_lines[i].strip().startswith("```"):
                block.append(md_lines[i].rstrip("\n"))
                i += 1
            i += 1
            num_counter = 0
            add_code_block(doc, block)
            continue

        # horizontal rule
        if re.fullmatch(r"(-{3,}|\*{3,})", stripped):
            add_rule(doc)
            num_counter = 0
            i += 1
            continue

        # table
        if is_table_row(stripped):
            rows = []
            while i < n and is_table_row(md_lines[i].strip()):
                if not is_separator(md_lines[i]):
                    rows.append(split_row(md_lines[i]))
                i += 1
            if rows:
                add_table(doc, rows)
            num_counter = 0
            continue

        # headings
        m = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if m:
            level = len(m.group(1))
            text = m.group(2).strip()
            if level == 1:
                # document title (already on cover)
                i += 1
                continue
            if level == 2:
                h = doc.add_heading(level=1)
            elif level == 3:
                h = doc.add_heading(level=2)
            elif level == 4:
                h = doc.add_heading(level=3)
            else:
                h = doc.add_heading(level=4)
            h.text = ""
            size = {2: 15, 3: 12.5, 4: 11, 5: 10.5}.get(level, 10.5)
            add_inline(
                h,
                text,
                size=size,
                color=ACCENT if level <= 3 else RGBColor(0x2F, 0x4F, 0x6F),
                base_bold=True,
            )
            num_counter = 0
            i += 1
            continue

        # blockquote (may be multi-line)
        if stripped.startswith(">"):
            block = []
            while i < n and md_lines[i].strip().startswith(">"):
                block.append(md_lines[i].strip().lstrip(">").strip())
                i += 1
            add_quote(doc, [b for b in block if b])
            num_counter = 0
            continue

        # list items
        m = re.match(r"^(\s*)([-*])\s+(.*)$", line)
        if m:
            level = len(m.group(1)) // 2
            num_counter = 0
            add_list_item(doc, m.group(3).strip(), level, numbered=False)
            i += 1
            continue
        m = re.match(r"^(\s*)(\d+)\.\s+(.*)$", line)
        if m:
            level = len(m.group(1)) // 2
            num_counter += 1
            add_list_item(doc, m.group(3).strip(), level, numbered=True, number=num_counter)
            i += 1
            continue

        # normal paragraph
        num_counter = 0
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.space_after = Pt(5)
        add_inline(p, stripped)
        i += 1

    out.parent.mkdir(parents=True, exist_ok=True)
    normalize_xml_order(doc)
    doc.save(str(out))
    print(f"wrote {out}")


def main(argv: list[str]) -> int:
    src = Path(argv[1]) if len(argv) > 1 else SRC
    out = Path(argv[2]) if len(argv) > 2 else OUT
    build(src, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
