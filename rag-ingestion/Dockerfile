FROM python:3.12-slim

# Python and Docling configuration
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV DOCLING_ARTIFACTS_PATH=/models

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Verify Docling converter and HybridChunker imports
RUN python -c "from docling.document_converter import DocumentConverter; from docling.chunking import HybridChunker; print('Docling installation verified successfully')"

# Copy FastAPI application
COPY app ./app

EXPOSE 8001

# Initialize persistent artifact directory and start API
CMD ["/bin/sh", "-c", "mkdir -p /models && exec uvicorn app.main:app --app-dir /app --host 0.0.0.0 --port 8001"]
