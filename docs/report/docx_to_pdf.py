#!/usr/bin/env python3
"""Convert report.docx to PDF with LibreOffice, filling in the table of contents first.

A plain `soffice --convert-to pdf` leaves pandoc's TOC field empty, because LibreOffice
does not update indexes on load. This script starts a private headless LibreOffice
(its own throwaway profile, so it does not touch a LibreOffice session the user has
open), opens the document over UNO, updates every index and field, and exports the PDF.

Usage: docx_to_pdf.py INPUT.docx OUTPUT.pdf
Runs only local processes; it reads INPUT and writes OUTPUT and a temporary profile dir.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

import uno
from com.sun.star.beans import PropertyValue


def prop(name, value):
    p = PropertyValue()
    p.Name, p.Value = name, value
    return p


def connect(pipe_name, timeout=60):
    local = uno.getComponentContext()
    resolver = local.ServiceManager.createInstanceWithContext(
        "com.sun.star.bridge.UnoUrlResolver", local)
    url = f"uno:pipe,name={pipe_name};urp;StarOffice.ComponentContext"
    deadline = time.time() + timeout
    while True:
        try:
            return resolver.resolve(url)
        except Exception:
            if time.time() > deadline:
                raise
            time.sleep(0.5)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src = os.path.abspath(sys.argv[1])
    dst = os.path.abspath(sys.argv[2])
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice:
        sys.exit("soffice not found")

    profile = tempfile.mkdtemp(prefix="lo-profile-")
    pipe_name = f"docx2pdf_{os.getpid()}"
    proc = subprocess.Popen(
        [soffice, "--headless", "--invisible", "--norestore", "--nologo",
         f"-env:UserInstallation=file://{profile}",
         f"--accept=pipe,name={pipe_name};urp;"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ctx = connect(pipe_name)
        desktop = ctx.ServiceManager.createInstanceWithContext(
            "com.sun.star.frame.Desktop", ctx)
        doc = desktop.loadComponentFromURL(
            uno.systemPathToFileUrl(src), "_blank", 0, (prop("Hidden", True),))
        indexes = doc.getDocumentIndexes()
        for i in range(indexes.getCount()):
            indexes.getByIndex(i).update()
        doc.getTextFields().refresh()
        # A second pass so page numbers settle after the TOC itself took up space.
        for i in range(indexes.getCount()):
            indexes.getByIndex(i).update()
        doc.storeToURL(uno.systemPathToFileUrl(dst),
                       (prop("FilterName", "writer_pdf_Export"),))
        doc.close(False)
        try:
            desktop.terminate()
        except Exception:
            pass  # the bridge drops as soffice exits; that is expected
    finally:
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(profile, ignore_errors=True)
    if not os.path.isfile(dst):
        sys.exit("PDF was not written")
    print(f"wrote {dst}")


if __name__ == "__main__":
    main()
