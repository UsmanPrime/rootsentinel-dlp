# Synthetic documents

Small Word and PDF files with invented text, each written by a different library: python-docx, pandoc and docx (Word);
ReportLab, fpdf2, PyMuPDF, PDFKit, pdf-lib and a Chromium browser (PDF). `scanned.png` is a page image for the character recognition. `test_document_files.py` reads and alters them.

`word.pdf` was printed by Microsoft Word with automatic hyphenation. `test_printed_pdf.py` compares it with the text in
`printed_note.py`.

Word files are stored as the parts of their package, so that every change can be reviewed. The tests pack them.
