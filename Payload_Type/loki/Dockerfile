# Public builder for the Loki Mythic payload service.
# The base image is pinned by digest for repeatable builds.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc-mingw-w64-x86-64 \
        make \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir mythic-container==0.6.0

RUN groupadd --system loki \
    && useradd --system --gid loki --create-home --home-dir /home/loki \
        --shell /usr/sbin/nologin loki

ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /Mythic/
COPY --chown=loki:loki . .

USER loki
CMD ["python3", "main.py"]