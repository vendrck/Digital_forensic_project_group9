#!/usr/bin/env bash
# Assemble the report chapters into report.docx (pandoc) and report.pdf (LibreOffice).
# Needs: pandoc, libreoffice/soffice with Python-UNO (libreoffice-pyuno). Run from anywhere.
set -euo pipefail
cd "$(dirname "$0")"

FILES=(metadata.yaml 00-abstract.md ch1.md ch2.md ch3.md ch4.md ch5.md ch6.md ch7.md refs.md)
for f in "${FILES[@]}"; do
  [[ -f "$f" ]] || { echo "missing $f"; exit 1; }
done

echo "Building report.docx ..."
pandoc "${FILES[@]}" \
  --from markdown+pipe_tables+yaml_metadata_block \
  --reference-doc=reference.docx \
  --toc --number-sections=false \
  -o report.docx

echo "Converting to report.pdf (LibreOffice via Python-UNO, updating TOC + fields) ..."
# A plain --convert-to leaves pandoc's TOC field empty, so docx_to_pdf.py opens the
# document over UNO, updates every index and field, then exports. (An earlier Basic-macro
# route stopped working on LibreOffice 26.x.) Fall back to a plain convert if it fails.
SOFFICE="$(command -v soffice || command -v libreoffice || true)"
# Remove the previous PDF first: the success check is "the PDF exists", so a stale
# copy would otherwise hide a failed export.
rm -f report.pdf
if ! timeout 180 python3 docx_to_pdf.py report.docx report.pdf; then
  echo "  UNO route failed; falling back to plain convert (TOC will be empty)"
  "$SOFFICE" --headless --convert-to pdf --outdir . report.docx >/dev/null 2>&1
fi

if [[ -f slides.md ]]; then
  echo "Building slides.pptx ..."
  pandoc slides.md -t pptx -o slides.pptx
fi

echo "Done:"
ls -la report.docx report.pdf slides.pptx 2>/dev/null
