FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DATABASE_PATH=/app/data/inventaris.db

# Pengguna non-root tanpa shell login dan tanpa home directory
RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid appgroup --no-create-home \
       --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

# Kode aplikasi dimiliki root dan hanya-baca bagi appuser
COPY app.py .
COPY templates/ templates/
COPY static/ static/

# Hanya direktori data yang dapat ditulis oleh appuser
RUN mkdir -p /app/data && chown appuser:appgroup /app/data

USER appuser

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=2).status == 200 else 1)"

# Satu worker agar pembatasan percobaan login konsisten; thread untuk konkurensi
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "--access-logfile", "-", "app:app"]
