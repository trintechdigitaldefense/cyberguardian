FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/tmp
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install --no-install-recommends -y python3.12 python3.12-venv ca-certificates \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*
RUN python3.12 -m venv /opt/venv
RUN groupadd --system --gid 10001 cyberguardian \
    && useradd --system --uid 10001 --gid 10001 --home-dir /nonexistent \
       --no-create-home --shell /usr/sbin/nologin cyberguardian
WORKDIR /app/control-plane/api
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY --chown=10001:10001 . .
ENV CG_DATA_DIR=/app/data
RUN mkdir -p /app/data \
    && chown 10001:10001 /app/data \
    && chmod 700 /app/data \
    && python assemble_main.py \
    && test -s main_full.py \
    && python -c "import ast; ast.parse(open('main_full.py').read())" \
    && chown 10001:10001 main_full.py
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)" || exit 1
USER 10001:10001
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
