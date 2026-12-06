#!/usr/bin/env bash
# Assemble the report chapters into report.docx (pandoc) and report.pdf (LibreOffice).
# Needs: pandoc, libreoffice/soffice. Run from anywhere.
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

echo "Converting to report.pdf (LibreOffice headless, updating TOC + fields) ..."
# LibreOffice does not populate the pandoc TOC field or page-number fields on a
# plain --convert-to load, so we drive it with a Basic macro that explicitly
# updates all indexes/fields before exporting the PDF. Fall back to a plain
# convert if the macro route fails for any reason.
SOFFICE="$(command -v soffice || command -v libreoffice || true)"
DOCX_PATH="$PWD/report.docx"
PDF_PATH="$PWD/report.pdf"

update_toc_and_export() {
  local prof mod
  prof="$(mktemp -d)"
  mod="$prof/user/basic/Standard"
  mkdir -p "$mod"
  cat > "$mod/Module1.xba" <<XBA
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE script:module PUBLIC "-//OpenOffice.org//DTD OfficeDocument 1.0//EN" "module.dtd">
<script:module xmlns:script="http://openoffice.org/2000/script" script:name="Module1" script:language="StarBasic">
Sub RunConvert
    Dim oDoc As Object
    Dim oArgs(0) As New com.sun.star.beans.PropertyValue
    oArgs(0).Name = "Hidden"
    oArgs(0).Value = True
    oDoc = StarDesktop.loadComponentFromURL(ConvertToURL("$DOCX_PATH"), "_blank", 0, oArgs())
    Dim oIndexes As Object, i As Integer
    oIndexes = oDoc.getDocumentIndexes()
    For i = 0 To oIndexes.getCount() - 1
        oIndexes.getByIndex(i).update()
    Next i
    oDoc.getTextFields().refresh()
    Dim oDisp As Object, oFrame As Object, noArgs()
    oFrame = oDoc.getCurrentController().getFrame()
    oDisp = createUnoService("com.sun.star.frame.DispatchHelper")
    oDisp.executeDispatch(oFrame, ".uno:UpdateAllIndexes", "", 0, noArgs())
    oDisp.executeDispatch(oFrame, ".uno:UpdateFields", "", 0, noArgs())
    Dim oExp(0) As New com.sun.star.beans.PropertyValue
    oExp(0).Name = "FilterName"
    oExp(0).Value = "writer_pdf_Export"
    oDoc.storeToURL(ConvertToURL("$PDF_PATH"), oExp())
    oDoc.close(False)
End Sub
</script:module>
XBA
  cat > "$mod/script.xlb" <<'XLB'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE library:library PUBLIC "-//OpenOffice.org//DTD OfficeDocument 1.0//EN" "library.dtd">
<library:library xmlns:library="http://openoffice.org/2000/library" library:name="Standard" library:readonly="false" library:passwordprotected="false">
 <library:element library:name="Module1"/>
</library:library>
XLB
  cat > "$prof/user/basic/script.xlc" <<'XLC'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE library:libraries PUBLIC "-//OpenOffice.org//DTD OfficeDocument 1.0//EN" "libraries.dtd">
<library:libraries xmlns:library="http://openoffice.org/2000/library" xmlns:xlink="http://www.w3.org/1999/xlink">
 <library:library library:name="Standard" xlink:href="$(user)/basic/Standard/script.xlb/" xlink:type="simple" library:link="false"/>
</library:libraries>
XLC
  "$SOFFICE" --headless --norestore -env:UserInstallation="file://$prof" \
    "vnd.sun.star.script:Standard.Module1.RunConvert?language=Basic&location=application" \
    >/dev/null 2>&1
  rm -rf "$prof"
  [[ -f "$PDF_PATH" ]]
}

if ! update_toc_and_export; then
  echo "  macro route failed; falling back to plain convert (TOC may be empty)"
  "$SOFFICE" --headless --convert-to pdf --outdir . report.docx >/dev/null 2>&1
fi

if [[ -f slides.md ]]; then
  echo "Building slides.pptx ..."
  pandoc slides.md -t pptx -o slides.pptx
fi

echo "Done:"
ls -la report.docx report.pdf slides.pptx 2>/dev/null
