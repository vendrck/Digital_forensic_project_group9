#!/usr/bin/env python3
"""Style docs/report/reference.docx into a black-only technology-report look.

Modifies the pandoc default reference.docx in place:
  - Normal/body: serif (Liberation Serif), 11pt, black, justified, sensible spacing
  - Heading 1/2/3: black, bold, clear size hierarchy
  - Title / Subtitle / Author / Date: centered, black
  - Hyperlink character style: black (no blue links)
  - A4 page, 2.5cm margins
  - Running header (not on the title page): short title left, PAGE field right,
    with a bottom border rule
All fonts forced to black per requirement; no em dashes introduced anywhere.
"""
import sys
from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_LINE_SPACING
from docx.enum.section import WD_SECTION
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

PATH = sys.argv[1] if len(sys.argv) > 1 else "reference.docx"
SHORT_TITLE = "IoT Forensics: A Smart Home Case Study"
BODY_FONT = "Liberation Serif"
BLACK = RGBColor(0x00, 0x00, 0x00)

doc = Document(PATH)


def set_black(font):
    font.color.rgb = BLACK


# ---- Normal / body ---------------------------------------------------------
normal = doc.styles["Normal"]
normal.font.name = BODY_FONT
normal.font.size = Pt(11)
set_black(normal.font)
# force east-asian/complex script font too so nothing falls back to a sans face
rpr = normal.element.get_or_add_rPr()
rfonts = rpr.get_or_add_rFonts()
for attr in ("w:ascii", "w:hAnsi", "w:cs"):
    rfonts.set(qn(attr), BODY_FONT)
pf = normal.paragraph_format
pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
pf.line_spacing = 1.3
pf.space_after = Pt(8)
pf.space_before = Pt(0)

# ---- Headings --------------------------------------------------------------
heading_sizes = {"Heading 1": 18, "Heading 2": 15, "Heading 3": 12.5,
                 "Heading 4": 11.5}
for name, size in heading_sizes.items():
    try:
        st = doc.styles[name]
    except KeyError:
        continue
    st.font.name = BODY_FONT
    st.font.size = Pt(size)
    st.font.bold = True
    st.font.italic = False
    set_black(st.font)
    hrpr = st.element.get_or_add_rPr()
    hrfonts = hrpr.get_or_add_rFonts()
    for attr in ("w:ascii", "w:hAnsi", "w:cs"):
        hrfonts.set(qn(attr), BODY_FONT)
    st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    st.paragraph_format.space_before = Pt(16 if name in ("Heading 1", "Heading 2") else 10)
    st.paragraph_format.space_after = Pt(6)
    st.paragraph_format.keep_with_next = True

# ---- Title / Subtitle / Author / Date -------------------------------------
title_specs = {
    "Title": (22, True, False),
    "Subtitle": (13, False, True),
    "Author": (12, False, False),
    "Date": (12, False, False),
}
for name, (size, bold, italic) in title_specs.items():
    try:
        st = doc.styles[name]
    except KeyError:
        continue
    st.font.name = BODY_FONT
    st.font.size = Pt(size)
    st.font.bold = bold
    st.font.italic = italic
    set_black(st.font)
    trpr = st.element.get_or_add_rPr()
    trfonts = trpr.get_or_add_rFonts()
    for attr in ("w:ascii", "w:hAnsi", "w:cs"):
        trfonts.set(qn(attr), BODY_FONT)
    st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    st.paragraph_format.space_after = Pt(6)

# ---- Hyperlink character style -> black, no underline ---------------------
try:
    link = doc.styles["Hyperlink"]
    set_black(link.font)
    link.font.underline = False
except KeyError:
    pass

# ---- TOC heading + TOC entry styles to black ------------------------------
for name in ("TOC Heading", "TOC 1", "TOC 2", "TOC 3"):
    try:
        st = doc.styles[name]
        set_black(st.font)
    except KeyError:
        pass

# ---- Page geometry: A4, 2.5cm margins -------------------------------------
section = doc.sections[0]
section.page_height = Cm(29.7)
section.page_width = Cm(21.0)
section.top_margin = Cm(2.5)
section.bottom_margin = Cm(2.5)
section.left_margin = Cm(2.5)
section.right_margin = Cm(2.5)
section.header_distance = Cm(1.5)
section.footer_distance = Cm(1.5)

# ---- Running header (suppressed on first/title page) -----------------------
section.different_first_page_header_footer = True

# keep the first-page header empty
first = section.first_page_header
first.is_linked_to_previous = False
if not first.paragraphs:
    first.add_paragraph()
first.paragraphs[0].text = ""

header = section.header
header.is_linked_to_previous = False
hp = header.paragraphs[0] if header.paragraphs else header.add_paragraph()
hp.text = ""
# right-aligned tab stop at the text-width edge (21 - 2.5 - 2.5 = 16cm)
hp.paragraph_format.tab_stops.add_tab_stop(Cm(16.0), WD_TAB_ALIGNMENT.RIGHT)

run_title = hp.add_run(SHORT_TITLE + "\t")
run_title.font.name = BODY_FONT
run_title.font.size = Pt(9.5)
run_title.font.color.rgb = BLACK

# PAGE field on the right
run_page = hp.add_run()
run_page.font.name = BODY_FONT
run_page.font.size = Pt(9.5)
run_page.font.color.rgb = BLACK
fld_begin = OxmlElement("w:fldChar")
fld_begin.set(qn("w:fldCharType"), "begin")
instr = OxmlElement("w:instrText")
instr.set(qn("xml:space"), "preserve")
instr.text = "PAGE"
fld_end = OxmlElement("w:fldChar")
fld_end.set(qn("w:fldCharType"), "end")
run_page._r.append(fld_begin)
run_page._r.append(instr)
run_page._r.append(fld_end)

# bottom border rule under the header paragraph
pPr = hp._p.get_or_add_pPr()
pBdr = OxmlElement("w:pBdr")
bottom = OxmlElement("w:bottom")
bottom.set(qn("w:val"), "single")
bottom.set(qn("w:sz"), "6")
bottom.set(qn("w:space"), "4")
bottom.set(qn("w:color"), "000000")
pBdr.append(bottom)
pPr.append(pBdr)

doc.save(PATH)
print("styled", PATH)
