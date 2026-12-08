# Hardened non-root Ephemeral QA & Browser Sandbox Runner
# Bundles Playwright Chromium + Selenium runtime deps + Python worker runner under UID 10001.
FROM mcr.microsoft.com/playwright/python:v1.50.0-noble AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-21-jre-headless \
      ca-certificates \
      curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 sentinelx \
    && useradd -m -u 10001 -g 10001 -s /usr/sbin/nologin sentinelx \
    && mkdir -p /app /app/artifacts /tmp/sentinelx-qa \
    && chown -R 10001:10001 /app /tmp/sentinelx-qa

WORKDIR /app

COPY pyproject.toml uv.lock ./
COPY security-engine ./security-engine
COPY ai-engine ./ai-engine
COPY forensics-engine ./forensics-engine
COPY test-data ./test-data

RUN pip install --no-cache-dir \
      ./ai-engine ./forensics-engine ./security-engine \
    && chmod -R a+rX /ms-playwright

USER 10001:10001

CMD ["python", "-m", "sentinelx_security.agent_runner", "--help"]
