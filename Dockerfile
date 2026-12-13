FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=7860 \
    TRIDENTGUARD_DB=/data/tridentguard.db

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md tridentguard.yml ./
COPY data ./data
COPY tridentguard ./tridentguard
RUN pip install --no-cache-dir --no-deps . \
 && useradd --system --create-home --uid 1000 app \
 && mkdir -p /data && chown -R app /data /app

USER app
EXPOSE 7860
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:%s/healthz'%os.environ['PORT'])"
CMD ["sh", "-c", "uvicorn tridentguard.web.app:app --host 0.0.0.0 --port ${PORT}"]
