FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install --no-install-recommends --only-upgrade -y openssl libssl3 openssl-provider-legacy libzstd1 util-linux bsdutils mount util-linux-extra libzstd1 \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 cyberguardian \
    && useradd --system --uid 10001 --gid 10001 --home-dir /nonexistent \
       --no-create-home --shell /usr/sbin/nologin cyberguardian
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY --chown=10001:10001 . .
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TMPDIR=/tmp
EXPOSE 3000
USER 10001:10001
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "3000"]
