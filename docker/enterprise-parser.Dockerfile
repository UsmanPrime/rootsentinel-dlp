# The official Python 3.13 slim image on Debian 12, pinned by digest, with the Debian packages of Tesseract and its English data.
FROM python@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
RUN apt-get update \
    && apt-get install --yes --no-install-recommends tesseract-ocr tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/rootsentinel/backend
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY backend/requirements-documents.lock ./
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements-documents.lock \
    && tesseract --list-langs | grep -Fx eng
COPY backend/app ./app
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python", "-B", "-m", "app.document_worker"]
