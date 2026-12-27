#!/usr/bin/env python3
"""Build an Elsevier submission manuscript DOCX (COSE, JSS or IS).

Target journal check: the Guides for Authors of Computers & Security (COSE),
the Journal of Systems and Software (JSS) and Information Systems (IS) state
"This journal follows a single anonymized review process" (single-blind).  A
single complete manuscript that carries the author block is therefore what is
built; journal-specific document
properties are chosen from the source file name:

    paper/zero_downtime_q1/out/manuscript_cose.docx
    paper/zero_downtime_q1/out/manuscript_jss.docx
    paper/zero_downtime_q1/out/manuscript_is.docx

Pipeline
--------
1. Preprocess ``manuscript_cose.md`` / ``manuscript_jss.md`` in memory (the source file is never
   modified): drop the internal drafting metadata lines (``**Target journal:**``,
   ``**Draft status:**``) and the Markdown thematic-break lines (``---``).
2. Convert the cleaned Markdown to DOCX with pandoc (pipe tables, inline
   bold/italic/code, lists and fenced code blocks are handled by pandoc).
3. Post-process with python-docx / lxml:
   - A4 single column, 2.2 cm margins, continuous line numbers (restart=continuous),
     "Page X of Y" footer;
   - Times New Roman 11 pt body, black heading hierarchy, justified text,
     centred title/author block, hanging-indent reference list;
   - all tables: fixed layout, content-measured column widths that always sum
     exactly to the text width (cannot overflow the margins), borders (top/bottom
     + header rule + light inner horizontal rules), light-grey shaded and repeated
     header row, cell padding, 9 pt table text (smaller only where a wide table
     needs it), rows cannot split across pages; tables up to 16 rows are kept on
     one page together with their caption;
   - fenced code blocks: Consolas 8 pt, wrapping enabled, light shading/border;
   - table captions: 9.5 pt, keep-with-next; reference entries: 10 pt hanging.

Requirements: pandoc >= 3.x (``--pandoc`` or ``PANDOC`` env var or on PATH) and
python-docx with Pillow + Liberation fonts for text measurement (falls back to a
conservative character-width estimate if Pillow/fonts are unavailable).

Usage:
    python3 paper/zero_downtime_q1/build_docx.py
    python3 paper/zero_downtime_q1/build_docx.py --out /tmp/manuscript_cose.docx
    python3 paper/zero_downtime_q1/build_docx.py --src paper/zero_downtime_q1/manuscript_jss.md \
        --out paper/zero_downtime_q1/out/manuscript_jss.docx
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = Path(__file__).resolve().parent
DEFAULT_SRC = HERE / "manuscript_cose.md"
DEFAULT_OUT = HERE / "out" / "manuscript_cose.docx"

# ----------------------------------------------------------------------------
# Page geometry and typography constants
# ----------------------------------------------------------------------------
PAGE_W_CM = 21.0
PAGE_H_CM = 29.7
MARGIN_LR_CM = 2.2
MARGIN_TB_CM = 2.2
TEXT_W_PT = (PAGE_W_CM - 2 * MARGIN_LR_CM) / 2.54 * 72.0      # 470.55 pt
TEXT_W_TWIPS = int(round(TEXT_W_PT * 20))                      # 9411 twips

SERIF = "Times New Roman"
MONO = "Consolas"
BODY_PT = 11.0
TABLE_PT_MAX = 9.0
TABLE_PT_STEPS = (9.0, 8.5, 8.0, 7.5, 7.0)
CAPTION_PT = 9.5
REFERENCE_PT = 10.0
CODE_PT = 8.0

# Table cell padding (twips): 30 twips top/bottom = 1.5 pt, 70 twips left/right = 3.5 pt
CELL_PAD_TB_TW = 30
CELL_PAD_LR_TW = 70
CELL_PAD_LR_PT = CELL_PAD_LR_TW / 20.0

# XML child ordering (OOXML schema order) for safe insertion
TBLPR_ORDER = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize",
               "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders",
               "shd", "tblLayout", "tblCellMar", "tblLook", "tblCaption", "tblDescription"]
TCPR_ORDER = ["cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd", "noWrap",
              "tcMar", "textDirection", "tcFitText", "vAlign", "hideMark"]
PPR_ORDER = ["pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr", "widowControl",
             "numPr", "suppressLineNumbers", "pBdr", "shd", "tabs", "suppressAutoHyphens",
             "kinsoku", "wordWrap", "overflowPunct", "topLinePunct", "autoSpaceDE",
             "autoSpaceDN", "bidi", "adjustRightInd", "snapToGrid", "spacing", "ind",
             "contextualSpacing", "mirrorIndents", "suppressOverlap", "jc", "textDirection",
             "textAlignment", "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr",
             "sectPr", "pPrChange"]
SECTPR_ORDER = ["headerReference", "footerReference", "footnotePr", "endnotePr", "type", "pgSz",
                "pgMar", "paperSrc", "pgBorders", "lnNumType", "pgNumType", "cols", "formProt",
                "vAlign", "noEndnote", "titlePg", "textDirection", "bidi", "rtlGutter", "docGrid",
                "printerSettings", "sectPrChange"]


# ----------------------------------------------------------------------------
# XML helpers
# ----------------------------------------------------------------------------
def _local(tag: str) -> str:
    return tag.split("}")[-1]


def insert_in_order(parent, element, order):
    """Insert *element* into *parent* respecting the OOXML child order."""
    tag = _local(element.tag)
    for old in list(parent):
        if _local(old.tag) == tag:
            parent.remove(old)
    idx = order.index(tag)
    for child in list(parent):
        ctag = _local(child.tag)
        if ctag in order and order.index(ctag) > idx:
            child.addprevious(element)
            return element
    parent.append(element)
    return element


def set_rfonts(rPr, font: str):
    """Set all four rFonts slots to *font* and strip theme-font attributes."""
    rfonts = rPr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rPr.insert(0, rfonts)
    for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
        if rfonts.get(qn(attr)) is not None:
            del rfonts.attrib[qn(attr)]
    for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        rfonts.set(qn(attr), font)


def set_size_cs(rPr, pt: float):
    """Mirror w:sz into w:szCs (complex-script size) so Word stays consistent."""
    sz = rPr.find(qn("w:sz"))
    if sz is not None:
        szcs = rPr.find(qn("w:szCs"))
        if szcs is None:
            szcs = OxmlElement("w:szCs")
            sz.addnext(szcs)
        szcs.set(qn("w:val"), sz.get(qn("w:val")))


def style_run_font(run, font: str, size_pt: float | None = None, bold: bool | None = None,
                   italic: bool | None = None, color: RGBColor | None = RGBColor(0, 0, 0)):
    run.font.name = font
    rPr = run._element.get_or_add_rPr()
    set_rfonts(rPr, font)
    if size_pt is not None:
        run.font.size = Pt(size_pt)
        set_size_cs(rPr, size_pt)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    if color is not None:
        run.font.color.rgb = color


def style_font(style, font: str, size_pt: float | None = None, bold: bool | None = None,
               italic: bool | None = None, color: RGBColor | None = RGBColor(0, 0, 0)):
    """Apply font/size/bold/italic/color to a paragraph or character style."""
    style.font.name = font
    rPr = style.element.get_or_add_rPr()
    set_rfonts(rPr, font)
    if size_pt is not None:
        style.font.size = Pt(size_pt)
        set_size_cs(rPr, size_pt)
    if bold is not None:
        style.font.bold = bold
    if italic is not None:
        style.font.italic = italic
    if color is not None:
        style.font.color.rgb = color


def add_field(paragraph, instr: str, placeholder: str, font: str, size_pt: float,
              color: RGBColor):
    """Append a Word field ({PAGE}, {NUMPAGES}, ...) to *paragraph*."""
    def _run_with(child):
        r = paragraph.add_run()
        r._element.append(child)
        style_run_font(r, font, size_pt, color=color)
        return r

    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    _run_with(begin)
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = f" {instr} "
    _run_with(it)
    sep = OxmlElement("w:fldChar")
    sep.set(qn("w:fldCharType"), "separate")
    _run_with(sep)
    r = paragraph.add_run(placeholder)
    style_run_font(r, font, size_pt, color=color)
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    _run_with(end)


def shade_paragraph(p, fill: str, border_color: str = "A6A6A6"):
    pPr = p._p.get_or_add_pPr()
    pbdr = OxmlElement("w:pBdr")
    for side, sz, color in (("top", "4", border_color), ("left", "12", border_color),
                            ("bottom", "4", border_color), ("right", "4", border_color)):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), sz)
        el.set(qn("w:space"), "3")
        el.set(qn("w:color"), color)
        pbdr.append(el)
    insert_in_order(pPr, pbdr, PPR_ORDER)
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    insert_in_order(pPr, shd, PPR_ORDER)


def set_cell_shading(cell, fill: str):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    insert_in_order(tcPr, shd, TCPR_ORDER)


def set_cell_borders(cell, bottom_sz: str | None = None, top_sz: str | None = None):
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    if top_sz:
        el = OxmlElement("w:top")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), top_sz)
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "000000")
        borders.append(el)
    if bottom_sz:
        el = OxmlElement("w:bottom")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), bottom_sz)
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "000000")
        borders.append(el)
    if len(borders):
        insert_in_order(tcPr, borders, TCPR_ORDER)


def set_cell_width(cell, twips: int):
    tcPr = cell._tc.get_or_add_tcPr()
    tcW = OxmlElement("w:tcW")
    tcW.set(qn("w:w"), str(int(twips)))
    tcW.set(qn("w:type"), "dxa")
    insert_in_order(tcPr, tcW, TCPR_ORDER)


def set_table_borders(table):
    tblPr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    spec = (("top", "single", "12", "000000"),
            ("left", "nil", "0", "auto"),
            ("bottom", "single", "12", "000000"),
            ("right", "nil", "0", "auto"),
            ("insideH", "single", "4", "A6A6A6"),
            ("insideV", "nil", "0", "auto"))
    for side, val, sz, color in spec:
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), val)
        if val != "nil":
            el.set(qn("w:sz"), sz)
            el.set(qn("w:space"), "0")
            el.set(qn("w:color"), color)
        borders.append(el)
    insert_in_order(tblPr, borders, TBLPR_ORDER)


def set_table_cell_margins(table, pad_lr_tw: int = CELL_PAD_LR_TW):
    tblPr = table._tbl.tblPr
    mar = OxmlElement("w:tblCellMar")
    for side, val in (("top", CELL_PAD_TB_TW), ("left", pad_lr_tw),
                      ("bottom", CELL_PAD_TB_TW), ("right", pad_lr_tw)):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), str(val))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    insert_in_order(tblPr, mar, TBLPR_ORDER)


def set_table_fixed_layout(table, total_twips: int):
    tblPr = table._tbl.tblPr
    tblW = OxmlElement("w:tblW")
    tblW.set(qn("w:w"), str(total_twips))
    tblW.set(qn("w:type"), "dxa")
    insert_in_order(tblPr, tblW, TBLPR_ORDER)
    jc = OxmlElement("w:jc")
    jc.set(qn("w:val"), "left")
    insert_in_order(tblPr, jc, TBLPR_ORDER)
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    insert_in_order(tblPr, layout, TBLPR_ORDER)
    ind = OxmlElement("w:tblInd")
    ind.set(qn("w:w"), "0")
    ind.set(qn("w:type"), "dxa")
    insert_in_order(tblPr, ind, TBLPR_ORDER)


def set_table_grid(table, widths_tw: list[int]):
    tbl = table._tbl
    grid = tbl.tblGrid
    # remove any existing gridCol entries and rebuild in column order
    for gc in list(grid):
        grid.remove(gc)
    for w in widths_tw:
        gc = OxmlElement("w:gridCol")
        gc.set(qn("w:w"), str(int(w)))
        grid.append(gc)


def mark_header_row(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    trPr.append(el)


def mark_row_cant_split(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:cantSplit")
    el.set(qn("w:val"), "true")
    trPr.append(el)


# ----------------------------------------------------------------------------
# Step 1: Markdown preprocessing (source file is never modified)
# ----------------------------------------------------------------------------
def preprocess_markdown(text: str) -> tuple[str, dict]:
    lines = text.replace("\r\n", "\n").split("\n")
    kept: list[str] = []
    stats = {"target_journal_removed": 0, "draft_status_removed": 0, "hrule_removed": 0}
    for ln in lines:
        s = ln.strip()
        if s.startswith("**Target journal:**"):
            stats["target_journal_removed"] += 1
            continue
        if s.startswith("**Draft status:**"):
            stats["draft_status_removed"] += 1
            continue
        if s == "---":
            stats["hrule_removed"] += 1
            continue
        kept.append(ln)
    return "\n".join(kept), stats


# ----------------------------------------------------------------------------
# Step 2: pandoc conversion
# ----------------------------------------------------------------------------
def find_pandoc(explicit: str | None) -> str:
    candidates = []
    if explicit:
        candidates.append(explicit)
    env = os.environ.get("PANDOC")
    if env:
        candidates.append(env)
    which = shutil.which("pandoc")
    if which:
        candidates.append(which)
    # Workspace-local pandoc used in this environment
    candidates.extend([
        "/workspace/.tmp_pandoc/pandoc-3.1.3/bin/pandoc",
        "/workspace/.tmp_pandoc/pandoc-3.1.3/pandoc",
    ])
    for c in candidates:
        if c and Path(c).is_file():
            return c
    raise FileNotFoundError(
        "pandoc not found: pass --pandoc PATH, set PANDOC, or put pandoc on PATH")


def run_pandoc(pandoc: str, src_md: Path, out_docx: Path, resource_dir: Path | None = None):
    cmd = [pandoc, str(src_md), "-f", "markdown", "-t", "docx", "-o", str(out_docx)]
    if resource_dir is not None:
        # figures are referenced relative to the source manuscript directory
        cmd += ["--resource-path", str(resource_dir)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"pandoc failed ({res.returncode}): {res.stderr.strip()}")
    if res.stderr.strip():
        print("[pandoc stderr]", res.stderr.strip())


# ----------------------------------------------------------------------------
# Text measurement for table column widths
# ----------------------------------------------------------------------------
class TextMeasurer:
    """Measure text width in points using Liberation fonts (metric-compatible
    with Times New Roman / Consolas is approximated by Liberation Serif / Sans)."""

    FONT_DIRS = [
        "/usr/share/fonts/truetype/liberation",
        "/usr/share/fonts/liberation",
        "/usr/share/fonts/truetype/msttcorefonts",
    ]

    def __init__(self):
        self._cache = {}
        self._pil = None
        try:
            from PIL import ImageFont  # type: ignore
            self._pil = ImageFont
        except Exception:
            self._pil = None
        self._paths = {}
        if self._pil is not None:
            for key, fname in (("serif", "LiberationSerif-Regular.ttf"),
                               ("serif:b", "LiberationSerif-Bold.ttf"),
                               ("mono", "LiberationMono-Regular.ttf"),
                               ("mono:b", "LiberationMono-Bold.ttf")):
                for d in self.FONT_DIRS:
                    p = Path(d) / fname
                    if p.is_file():
                        self._paths[key] = str(p)
                        break

    def _font(self, pt: float, bold: bool, mono: bool):
        kind = "mono" if mono else "serif"
        key = (kind, bold, round(pt * 4))
        if key not in self._cache:
            path = self._paths.get(kind + (":b" if bold else "")) or self._paths.get(kind)
            if self._pil is None or path is None:
                self._cache[key] = None
            else:
                self._cache[key] = self._pil.truetype(path, int(round(pt * 4)))
        return self._cache[key]

    def width_pt(self, text: str, pt: float, bold: bool = False, mono: bool = False) -> float:
        if not text:
            return 0.0
        f = self._font(pt, bold, mono)
        if f is None:
            # conservative fallback: 0.55 em for serif, 0.62 em for mono
            em = 0.62 if mono else (0.56 if bold else 0.52)
            return len(text) * em * pt
        return f.getlength(text) / 4.0


def _cell_meta(cell) -> tuple[str, bool, bool]:
    """Return (text, is_bold, is_mono) for a table cell."""
    texts = []
    mono = False
    bold_flags = []
    for p in cell.paragraphs:
        texts.append(p.text)
        for r in p.runs:
            if not r.text.strip():
                continue
            if r.style is not None and r.style.name == "Verbatim Char":
                mono = True
            bold_flags.append(bool(r.bold))
    text = " ".join(t.strip() for t in texts if t.strip())
    is_bold = bool(bold_flags) and all(bold_flags)
    return text, is_bold, mono


_TOKEN_SPLIT = re.compile(r"(?<=[-/_:])")   # break after hyphen/slash/underscore/colon, not inside numbers


def _break_tokens(text: str) -> list[str]:
    toks = []
    for w in text.split():
        for part in _TOKEN_SPLIT.split(w):
            if part:
                toks.append(part)
    return toks


def table_pad_lr_tw(ncol: int) -> int:
    """Horizontal cell padding: slightly tighter for 10+ column tables so that
    the text stays at 8-9 pt instead of shrinking further."""
    return 50 if ncol >= 10 else CELL_PAD_LR_TW


def choose_table_font_size(table, measurer: TextMeasurer, total_pt: float) -> float:
    """Pick the largest table font size in TABLE_PT_STEPS whose minimum
    (longest-token) column widths still fit the text width with ~5 pt margin."""
    ncol = len(table.columns)
    budget = total_pt * 0.985
    pad = 2 * (table_pad_lr_tw(ncol) / 20.0) + 1.0
    for fs in TABLE_PT_STEPS:
        mins = []
        for ci in range(ncol):
            mxt = 0.0
            nat = 0.0
            for ri, row in enumerate(table.rows):
                txt, bold, mono = _cell_meta(row.cells[ci])
                b = bold or ri == 0
                nat = max(nat, measurer.width_pt(txt, fs, b, mono))
                for tok in _break_tokens(txt):
                    mxt = max(mxt, measurer.width_pt(tok, fs, b, mono))
            nat_w = nat + pad
            mn = min(nat_w, max(min(mxt + pad, 60.0), 18.0))
            mins.append(mn)
        if sum(mins) <= budget:
            return fs
    return TABLE_PT_STEPS[-1]


def compute_col_widths(table, fs: float, measurer: TextMeasurer, total_pt: float) -> list[float]:
    """Allocate column widths (pt) summing exactly to total_pt.

    Each column starts at a minimum width (its longest breakable token, capped)
    and receives a share of the leftover space proportional to how much it wants
    beyond that minimum (its unwrapped line width), capped at natural width + 8 pt
    so short columns are not stretched needlessly."""
    ncol = len(table.columns)
    pad = 2 * (table_pad_lr_tw(ncol) / 20.0) + 1.0
    mins, wants, caps = [], [], []
    for ci in range(ncol):
        mxt = 0.0
        nat = 0.0
        for ri, row in enumerate(table.rows):
            txt, bold, mono = _cell_meta(row.cells[ci])
            b = bold or ri == 0
            nat = max(nat, measurer.width_pt(txt, fs, b, mono))
            for tok in _break_tokens(txt):
                mxt = max(mxt, measurer.width_pt(tok, fs, b, mono))
        nat_w = nat + pad
        mn = min(nat_w, max(min(mxt + pad, 60.0), 18.0))
        mn = min(mn, max(18.0, total_pt * 0.25))
        mins.append(mn)
        wants.append(max(nat_w - mn, 0.0))
        caps.append(max(nat_w + 12.0, mn))

    if sum(mins) > total_pt:
        # extremely wide table: scale minimum widths down proportionally
        scale = total_pt / sum(mins)
        widths = [m * scale for m in mins]
        return _round_to_total(widths, total_pt)

    fixed = {}
    active = list(range(ncol))
    avail = total_pt - sum(mins)
    for _ in range(ncol + 1):
        if not active or avail <= 0.01:
            break
        weights = {i: wants[i] ** 0.65 for i in active}
        total_want = sum(weights.values())
        if total_want <= 0.01:
            # distribute equally among remaining active columns if they still have cap room
            shares = {i: avail / len(active) for i in active}
        else:
            shares = {i: avail * weights[i] / total_want for i in active}
        over = [i for i in active if mins[i] + shares[i] > caps[i] + 1e-6]
        if not over:
            break
        for i in over:
            fixed[i] = caps[i]
            avail -= (caps[i] - mins[i])
            active.remove(i)
    widths = []
    for i in range(ncol):
        if i in fixed:
            widths.append(fixed[i])
        elif i in active and active:
            weights = {j: wants[j] ** 0.65 for j in active}
            total_want = sum(weights.values())
            share = (avail * weights[i] / total_want) if total_want > 0.01 else avail / len(active)
            widths.append(mins[i] + max(share, 0.0))
        else:
            widths.append(mins[i])
    return _round_to_total(widths, total_pt)


def _round_to_total(widths: list[float], total_pt: float) -> list[float]:
    tw = [int(w * 20) for w in widths]
    target = int(round(total_pt * 20))
    diff = target - sum(tw)
    # spread the rounding difference on the widest column(s)
    order = sorted(range(len(tw)), key=lambda i: tw[i], reverse=True)
    k = 0
    while diff != 0 and order:
        i = order[k % len(order)]
        step = 1 if diff > 0 else -1
        if tw[i] + step > 200:  # never shrink a column below 10 pt
            tw[i] += step
            diff -= step
        k += 1
        if k > 10000:
            break
    # float view in pt for reporting
    return [w / 20.0 for w in tw]


# ----------------------------------------------------------------------------
# Step 3: post-processing
# ----------------------------------------------------------------------------
def configure_page(doc):
    for section in doc.sections:
        section.page_width = Cm(PAGE_W_CM)
        section.page_height = Cm(PAGE_H_CM)
        section.left_margin = Cm(MARGIN_LR_CM)
        section.right_margin = Cm(MARGIN_LR_CM)
        section.top_margin = Cm(MARGIN_TB_CM)
        section.bottom_margin = Cm(MARGIN_TB_CM)
        section.header_distance = Cm(1.1)
        section.footer_distance = Cm(1.1)

        # continuous line numbering for the whole manuscript (all sections)
        sectPr = section._sectPr
        ln = OxmlElement("w:lnNumType")
        ln.set(qn("w:countBy"), "1")
        # NB: omit w:start: its OOXML default is 1 (Word shows 1,2,...), while
        # LibreOffice's DOCX import treats an explicit w:start as an offset
        # (start="1" would render 2,3,... in LibreOffice PDF export).
        ln.set(qn("w:restart"), "continuous")
        ln.set(qn("w:distance"), "340")   # 17 pt from the text edge
        insert_in_order(sectPr, ln, SECTPR_ORDER)

        # footer: "Page X of Y"
        footer = section.footer
        footer.is_linked_to_previous = False
        fp = footer.paragraphs[0] if footer.paragraphs else footer.add_paragraph()
        for r in list(fp.runs):
            r._element.getparent().remove(r._element)
        fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        fp.paragraph_format.space_before = Pt(0)
        fp.paragraph_format.space_after = Pt(0)
        fp.paragraph_format.line_spacing = 1.0
        run = fp.add_run("Page ")
        style_run_font(run, SERIF, 9, color=RGBColor(0x59, 0x59, 0x59))
        add_field(fp, "PAGE", "1", SERIF, 9, RGBColor(0x59, 0x59, 0x59))
        run = fp.add_run(" of ")
        style_run_font(run, SERIF, 9, color=RGBColor(0x59, 0x59, 0x59))
        add_field(fp, "NUMPAGES", "1", SERIF, 9, RGBColor(0x59, 0x59, 0x59))


def _find_style(doc, name: str):
    for s in doc.styles:
        if s.name == name:
            return s
    return None


def configure_styles(doc):
    # docDefaults: Times New Roman 11 pt black
    styles_el = doc.styles.element
    rpr_def = styles_el.find(qn("w:docDefaults")).find(qn("w:rPrDefault")).find(qn("w:rPr"))
    set_rfonts(rpr_def, SERIF)
    for tag in ("w:sz", "w:szCs"):
        el = rpr_def.find(qn(tag))
        if el is None:
            el = OxmlElement(tag)
            rpr_def.append(el)
        el.set(qn("w:val"), str(int(BODY_PT * 2)))

    normal = _find_style(doc, "Normal")
    style_font(normal, SERIF, BODY_PT, color=RGBColor(0, 0, 0))
    pf = normal.paragraph_format
    pf.space_before = Pt(0)
    pf.space_after = Pt(6)
    pf.line_spacing = 1.15
    pf.widow_control = True

    body = _find_style(doc, "Body Text")
    if body is not None:
        style_font(body, SERIF, BODY_PT)
        body.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        body.paragraph_format.space_before = Pt(0)
        body.paragraph_format.space_after = Pt(6)
        body.paragraph_format.line_spacing = 1.15

    first = _find_style(doc, "First Paragraph")
    if first is not None:
        style_font(first, SERIF, BODY_PT)
        first.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        first.paragraph_format.space_before = Pt(0)
        first.paragraph_format.space_after = Pt(6)
        first.paragraph_format.line_spacing = 1.15

    compact = _find_style(doc, "Compact")
    if compact is not None:
        style_font(compact, SERIF, BODY_PT)
        compact.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        compact.paragraph_format.space_before = Pt(0)
        compact.paragraph_format.space_after = Pt(3)
        compact.paragraph_format.line_spacing = 1.15

    h1 = _find_style(doc, "Heading 1")
    style_font(h1, SERIF, 17, bold=True, italic=False, color=RGBColor(0, 0, 0))
    h1.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    h1.paragraph_format.space_before = Pt(0)
    h1.paragraph_format.space_after = Pt(8)
    h1.paragraph_format.line_spacing = 1.05
    h1.paragraph_format.keep_with_next = True

    h2 = _find_style(doc, "Heading 2")
    style_font(h2, SERIF, 13.5, bold=True, italic=False, color=RGBColor(0, 0, 0))
    h2.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h2.paragraph_format.space_before = Pt(16)
    h2.paragraph_format.space_after = Pt(6)
    h2.paragraph_format.line_spacing = 1.05
    h2.paragraph_format.keep_with_next = True
    # thin bottom rule under section headings
    pPr = h2.element.get_or_add_pPr()
    pbdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "6")
    bottom.set(qn("w:space"), "2")
    bottom.set(qn("w:color"), "8C8C8C")
    pbdr.append(bottom)
    insert_in_order(pPr, pbdr, PPR_ORDER)

    h3 = _find_style(doc, "Heading 3")
    style_font(h3, SERIF, 11.5, bold=True, italic=False, color=RGBColor(0, 0, 0))
    h3.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h3.paragraph_format.space_before = Pt(11)
    h3.paragraph_format.space_after = Pt(4)
    h3.paragraph_format.line_spacing = 1.05
    h3.paragraph_format.keep_with_next = True

    # inline code character style
    verb = _find_style(doc, "Verbatim Char")
    if verb is not None:
        style_font(verb, MONO, 9.5)

    # fenced code blocks
    src = _find_style(doc, "Source Code")
    if src is not None:
        style_font(src, MONO, CODE_PT)
        spf = src.paragraph_format
        spf.space_before = Pt(6)
        spf.space_after = Pt(8)
        spf.line_spacing = 1.0
        spf.left_indent = Cm(0.15)
        spf.right_indent = Cm(0.05)
        spf.keep_together = True
        el = src.element
        pPr = el.get_or_add_pPr()
        # pandoc sets <w:wordWrap w:val="off"/> which lets long lines run past the margin
        ww = pPr.find(qn("w:wordWrap"))
        if ww is not None:
            pPr.remove(ww)
        pbdr = OxmlElement("w:pBdr")
        for side, sz in (("top", "4"), ("left", "12"), ("bottom", "4"), ("right", "4")):
            e = OxmlElement(f"w:{side}")
            e.set(qn("w:val"), "single")
            e.set(qn("w:sz"), sz)
            e.set(qn("w:space"), "4")
            e.set(qn("w:color"), "A6A6A6")
            pbdr.append(e)
        insert_in_order(pPr, pbdr, PPR_ORDER)
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), "F5F5F5")
        insert_in_order(pPr, shd, PPR_ORDER)

    # hyperlinks (if any)
    link = _find_style(doc, "Hyperlink")
    if link is not None:
        style_font(link, SERIF, BODY_PT, color=RGBColor(0x1F, 0x4E, 0x79))
        link.font.underline = True


AUTHOR_LINE_RE = re.compile(r"^Author:\s*(.+)$")
CAPTION_RE = re.compile(r"^Table\s+\d+[a-z]?(?:\.|\s)")


def format_paragraphs(doc):
    """Paragraph-level clean-up outside tables."""
    paras = list(doc.paragraphs)
    next_style = [paras[i + 1].style.name if i + 1 < len(paras) and paras[i + 1].style is not None
                  else "" for i in range(len(paras))]
    for pi, p in enumerate(paras):
        text = p.text
        sname = p.style.name if p.style is not None else ""
        # a short lead-in line directly before a fenced code block stays with the block
        if next_style[pi] == "Source Code" and sname not in ("Source Code", "Heading 1", "Heading 2"):
            p.paragraph_format.keep_with_next = True
            p.paragraph_format.keep_together = True

        # Title: make direct run formatting explicit (overrides theme fonts)
        if sname == "Heading 1":
            for r in p.runs:
                style_run_font(r, SERIF, 17, bold=True, italic=False, color=RGBColor(0, 0, 0))
            continue

        # Section / subsection headings
        if sname == "Heading 2":
            for r in p.runs:
                style_run_font(r, SERIF, 13.5, bold=True, italic=False, color=RGBColor(0, 0, 0))
            continue
        if sname == "Heading 3":
            for r in p.runs:
                style_run_font(r, SERIF, 11.5, bold=True, italic=False, color=RGBColor(0, 0, 0))
            continue

        # Title-page author block: "Jongjae Lee" / "Independent Researcher · ORCID: ..."
        m = AUTHOR_LINE_RE.match(text.strip())
        if m and len(text) < 200 and "Jongjae Lee" in text:
            rest = m.group(1).strip()
            parts = [s.strip() for s in rest.split(" · ") if s.strip()]
            for r in list(p.runs):
                r._element.getparent().remove(r._element)
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(14)
            p.paragraph_format.line_spacing = 1.1
            if parts:
                r = p.add_run(parts[0])
                style_run_font(r, SERIF, 12.5, bold=True)
                if len(parts) > 1:
                    r.add_break()
                    r2 = p.add_run(" · ".join(parts[1:]))
                    style_run_font(r2, SERIF, 10.5, bold=False)
            continue

        # Keywords line: keep compact and slightly separated from the abstract
        if text.strip().startswith("Keywords:"):
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(10)
            p.paragraph_format.line_spacing = 1.15
            for r in p.runs:
                style_run_font(r, SERIF, BODY_PT, bold=r.bold)
            continue

        # Table captions: 9.5 pt, keep with the table that follows
        if CAPTION_RE.match(text.strip()) and text.strip().startswith("Table "):
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_before = Pt(10)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.line_spacing = 1.05
            p.paragraph_format.keep_with_next = True
            p.paragraph_format.keep_together = True
            for r in p.runs:
                style_run_font(r, SERIF, CAPTION_PT, bold=True)
            continue

        # Source-code blocks (single paragraph with soft line breaks)
        if sname == "Source Code":
            for r in p.runs:
                style_run_font(r, MONO, CODE_PT, bold=False, italic=False,
                               color=RGBColor(0x1F, 0x1F, 0x1F))
            shade_paragraph(p, "F5F5F5")
            continue

        # Reference list entries: [n] ...
        if re.match(r"^\[\d+\]\s", text.strip()):
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.left_indent = Cm(0.7)
            p.paragraph_format.first_line_indent = Cm(-0.7)
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.line_spacing = 1.05
            for r in p.runs:
                style_run_font(r, SERIF, REFERENCE_PT, bold=r.bold, italic=r.italic)
                if r.style is not None and r.style.name == "Verbatim Char":
                    style_run_font(r, MONO, REFERENCE_PT - 1.0, bold=r.bold, italic=r.italic)
            continue

        # Bullet / numbered list items: normalise spacing, keep TNR 11
        pPr = p._p.pPr
        has_num = pPr is not None and pPr.find(qn("w:numPr")) is not None
        if has_num or sname == "Compact":
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.line_spacing = 1.15
            for r in p.runs:
                if r.style is not None and r.style.name == "Verbatim Char":
                    style_run_font(r, MONO, 9.5)
                else:
                    style_run_font(r, SERIF, BODY_PT, bold=r.bold, italic=r.italic)
            continue

        # Ordinary body paragraphs: explicit TNR 11 with consistent inline code
        if sname in ("Body Text", "First Paragraph", "Normal"):
            for r in p.runs:
                if r.style is not None and r.style.name == "Verbatim Char":
                    style_run_font(r, MONO, 9.5)
                else:
                    style_run_font(r, SERIF, BODY_PT, bold=r.bold, italic=r.italic)


def format_tables(doc, measurer: TextMeasurer) -> list[dict]:
    summary = []
    for ti, table in enumerate(doc.tables):
        ncol = len(table.columns)
        fs = choose_table_font_size(table, measurer, TEXT_W_PT)
        widths_pt = compute_col_widths(table, fs, measurer, TEXT_W_PT)
        widths_tw = [int(round(w * 20)) for w in widths_pt]
        # make the twip sum exact
        diff = TEXT_W_TWIPS - sum(widths_tw)
        widths_tw[widths_tw.index(max(widths_tw))] += diff
        widths_pt = [w / 20.0 for w in widths_tw]

        set_table_fixed_layout(table, sum(widths_tw))
        set_table_borders(table)
        set_table_cell_margins(table, table_pad_lr_tw(ncol))
        set_table_grid(table, widths_tw)
        table.alignment = WD_TABLE_ALIGNMENT.LEFT

        nrows = len(table.rows)
        keep_together = nrows <= 16
        for ri, row in enumerate(table.rows):
            mark_row_cant_split(row)
            if ri == 0:
                mark_header_row(row)
            for ci, cell in enumerate(row.cells):
                set_cell_width(cell, widths_tw[ci] if ci < len(widths_tw) else widths_tw[-1])
                if ri == 0:
                    set_cell_shading(cell, "D9D9D9")
                    set_cell_borders(cell, bottom_sz="8", top_sz="8")
                elif ri == nrows - 1:
                    set_cell_borders(cell, bottom_sz="12")
                for p in cell.paragraphs:
                    p.paragraph_format.space_before = Pt(0)
                    p.paragraph_format.space_after = Pt(0)
                    p.paragraph_format.line_spacing = 1.0
                    p.paragraph_format.keep_together = True
                    if keep_together and ri < nrows - 1:
                        p.paragraph_format.keep_with_next = True
                    for r in p.runs:
                        mono = r.style is not None and r.style.name == "Verbatim Char"
                        fnt = MONO if mono else SERIF
                        sz = (fs - 0.5) if mono else fs
                        style_run_font(r, fnt, sz, bold=True if ri == 0 else r.bold)
        summary.append({
            "index": ti + 1, "rows": nrows, "cols": ncol, "font_pt": fs,
            "widths_cm": [round(w / 72 * 2.54, 2) for w in widths_pt],
            "total_pt": round(sum(widths_pt), 1),
        })
    return summary


def set_core_properties(doc, src: Path | None = None):
    title = ""
    keywords = ""
    for p in doc.paragraphs:
        if p.style is not None and p.style.name == "Heading 1" and not title:
            title = p.text.strip()
        if p.text.strip().startswith("Keywords:"):
            keywords = p.text.split(":", 1)[1].strip()
    cp = doc.core_properties
    cp.title = title
    cp.author = "Jongjae Lee"
    cp.last_modified_by = "Jongjae Lee"
    if src is not None and src.stem.lower().endswith("_is"):
        cp.subject = "Manuscript for Information Systems (IS)"
        cp.comments = ("Single-anonymized (single-blind) review per the Elsevier Information "
                       "Systems Guide for Authors; complete manuscript with author block, "
                       "continuous line numbers and page numbers.")
    elif src is not None and "jss" in src.name.lower():
        cp.subject = "Manuscript for Journal of Systems and Software (JSS)"
        cp.comments = ("Single-anonymized (single-blind) review per the Elsevier Journal of "
                       "Systems and Software Guide for Authors; complete manuscript with author "
                       "block, continuous line numbers and page numbers.")
    else:
        cp.subject = "Manuscript for Computers & Security (COSE)"
        cp.comments = ("Single-anonymized (single-blind) review per the Elsevier Computers & "
                       "Security Guide for Authors; complete manuscript with author block, "
                       "continuous line numbers and page numbers.")
    cp.keywords = keywords
    cp.category = "Research article"


# ----------------------------------------------------------------------------
# Audit
# ----------------------------------------------------------------------------
def audit_docx(docx_path: Path, markdown_text: str, table_summary: list[dict]) -> list[str]:
    problems = []
    d = Document(str(docx_path))
    expected_tables = sum(1 for ln in markdown_text.split("\n") if ln.strip().startswith("|---"))
    if len(d.tables) != expected_tables:
        problems.append(f"expected {expected_tables} tables, found {len(d.tables)}")
    # widths must not exceed the text area
    for t in table_summary:
        if t["total_pt"] > TEXT_W_PT + 0.2:
            problems.append(f"table {t['index']} wider than text area: {t['total_pt']} pt")
    # no markdown syntax should survive into the document text
    full_text = []
    for p in d.paragraphs:
        full_text.append(p.text)
    for tb in d.tables:
        for row in tb.rows:
            for c in row.cells:
                full_text.append(c.text)
    joined = "\n".join(full_text)
    # "***@" is the masked DSN password that is legitimate manuscript content
    marker_text = joined.replace("***@", "@")
    for marker in ("**", "```", "|---"):
        if marker in marker_text:
            problems.append(f"leftover markdown marker {marker!r} in document text")
    for banned in ("Draft status:", "Target journal:"):
        if banned in joined:
            problems.append(f"internal metadata leaked into Word: {banned!r}")
    # every table must have at least one non-empty body cell and identical column grid
    for ti, tb in enumerate(d.tables):
        ncol = len(tb.columns)
        nonempty = sum(1 for row in tb.rows for c in row.cells if c.text.strip())
        if nonempty == 0:
            problems.append(f"table {ti + 1} is empty")
        grid = tb._tbl.tblGrid.findall(qn("w:gridCol"))
        if len(grid) != ncol:
            problems.append(f"table {ti + 1} grid mismatch: {len(grid)} gridCol vs {ncol} cols")
    # line numbering + footer page field present
    sectPr = d.sections[0]._sectPr
    if sectPr.find(qn("w:lnNumType")) is None:
        problems.append("missing line numbering (w:lnNumType)")
    footer_xml = d.sections[0].footer._element.xml
    if "PAGE" not in footer_xml or "NUMPAGES" not in footer_xml:
        problems.append("footer PAGE/NUMPAGES field missing")
    return problems


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def build(src: Path = DEFAULT_SRC, out: Path = DEFAULT_OUT, pandoc: str | None = None,
          keep_intermediate: Path | None = None) -> Path:
    raw = src.read_text(encoding="utf-8")
    cleaned, stats = preprocess_markdown(raw)
    print(f"[preprocess] removed: {stats}")

    measurer = TextMeasurer()
    if not measurer._paths:
        print("[warn] Liberation fonts not found; using conservative width estimates")

    tmp_ctx = tempfile.TemporaryDirectory(prefix="docx_build_") if keep_intermediate is None else None
    work = Path(tmp_ctx.name) if tmp_ctx is not None else Path(keep_intermediate)
    work.mkdir(parents=True, exist_ok=True)
    try:
        md_path = work / f"{src.stem}.preprocessed.md"
        base_docx = work / f"{src.stem}.base.docx"
        md_path.write_text(cleaned, encoding="utf-8")
        pandoc_bin = find_pandoc(pandoc)
        print(f"[pandoc] {pandoc_bin}")
        run_pandoc(pandoc_bin, md_path, base_docx, resource_dir=src.resolve().parent)

        doc = Document(str(base_docx))
        print(f"[docx] pandoc output: {len(doc.paragraphs)} paragraphs, {len(doc.tables)} tables")

        configure_page(doc)
        configure_styles(doc)
        format_paragraphs(doc)
        table_summary = format_tables(doc, measurer)
        for t in table_summary:
            print(f"  table {t['index']:2d}: {t['rows']:2d}x{t['cols']:2d} font={t['font_pt']} pt "
                  f"widths={t['widths_cm']} total={t['total_pt']} pt")
        set_core_properties(doc, src)

        out.parent.mkdir(parents=True, exist_ok=True)
        doc.save(str(out))
        print(f"[save] {out} ({out.stat().st_size} bytes)")

        problems = audit_docx(out, raw, table_summary)
        if problems:
            for pr in problems:
                print("[audit] PROBLEM:", pr)
            raise SystemExit(1)
        print(f"[audit] OK: {len(Document(str(out)).tables)} tables, line numbers, page-number footer, no markdown leftovers")
        return out
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def main() -> int:
    ap = argparse.ArgumentParser(description="Build a COSE/JSS manuscript DOCX from Markdown")
    ap.add_argument("--src", type=Path, default=DEFAULT_SRC)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--pandoc", default=None, help="path to pandoc binary")
    ap.add_argument("--keep-intermediate", type=Path, default=None,
                    help="directory to keep preprocessed markdown + pandoc docx")
    args = ap.parse_args()
    build(args.src, args.out, args.pandoc, args.keep_intermediate)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
