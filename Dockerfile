# syntax=docker/dockerfile:1
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY seccontext ./seccontext

RUN pip install --no-cache-dir --upgrade pip \
    && pip wheel --no-cache-dir --wheel-dir /wheels ".[mcp]"

FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="SecContext" \
      org.opencontainers.image.description="Token-budgeted AI Security Context, Self-Evolving Prompt-Injection Firewall & Inline MCP Proxy" \
      org.opencontainers.image.vendor="ARX AMANI Technologies Limited" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

RUN groupadd --gid 10001 seccontext \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home seccontext \
    && mkdir -p /data /scans \
    && chown -R seccontext:seccontext /data /scans

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels

USER seccontext
WORKDIR /data

ENV SECCONTEXT_DB=/data/seccontext.db \
    SECCONTEXT_WORKSPACE=default \
    SECCONTEXT_FIREWALL_MODE=redact \
    PYTHONUNBUFFERED=1

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)" || exit 1

ENTRYPOINT ["seccontext"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8787"]
