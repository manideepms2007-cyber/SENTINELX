# Hardened non-root Python 3.12 Worker (Security, AI, Forensics)
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_NO_CACHE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 sentinelx \
    && useradd -m -u 10001 -g 10001 -s /usr/sbin/nologin sentinelx

WORKDIR /app

COPY pyproject.toml uv.lock ./
COPY security-engine ./security-engine
COPY ai-engine ./ai-engine
COPY forensics-engine ./forensics-engine
COPY test-data ./test-data

RUN pip install --no-cache-dir \
      ./ai-engine ./forensics-engine ./security-engine

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["python", "-m", "uvicorn", "sentinelx_security.app:app", "--host", "0.0.0.0", "--port", "8000"]
