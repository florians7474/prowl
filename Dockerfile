# Prowl autonomous image: the engine plus the open source tools it drives,
# so the whole thing runs from one container with nothing else to install.

# ---- Stage 1: build the Go-based tools ----
FROM golang:latest AS gotools
# Let Go fetch the exact toolchain a tool asks for (some require a newer Go).
ENV GOBIN=/out \
    GOTOOLCHAIN=auto
RUN mkdir -p /out && \
    go install github.com/rverton/webanalyze/cmd/webanalyze@latest && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install github.com/ffuf/ffuf/v2@latest

# ---- Stage 2: runtime ----
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates curl unzip nmap \
    && rm -rf /var/lib/apt/lists/*

# Chromium powers the optional JavaScript-rendering crawl (katana -headless), which
# reaches SPA routes a plain crawl misses. Best-effort: if it is absent, that one
# discovery option simply returns nothing and the rest of the engine is unaffected.
# The engine runs it isolated and kills its whole process group, so it cannot linger.
RUN apt-get update \
    && (apt-get install -y --no-install-recommends chromium || true) \
    && rm -rf /var/lib/apt/lists/*

# sqlmap (Python), exposed as a simple `sqlmap` command
RUN git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap && \
    printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap && \
    chmod +x /usr/local/bin/sqlmap

# feroxbuster: recursive content discovery for the noisy tier (prebuilt binary)
RUN curl -sSL -o /tmp/ferox.zip \
      https://github.com/epi052/feroxbuster/releases/latest/download/x86_64-linux-feroxbuster.zip \
    && cd /tmp && unzip -q ferox.zip && mv feroxbuster /usr/local/bin/ \
    && chmod +x /usr/local/bin/feroxbuster && rm -f /tmp/ferox.zip

# The Go tools built in stage 1
COPY --from=gotools /out/ /usr/local/bin/

# Heavy, source-independent downloads first, so a code change does not force them
# to run again. Bump TOOLDATA_REFRESH (or build with --no-cache) to pull fresh
# nuclei templates and webanalyze fingerprints.
ARG TOOLDATA_REFRESH=2026-12-19

# Technology fingerprints for webanalyze, next to where the engine runs
RUN mkdir -p /app/engine && cd /app/engine && (webanalyze -update || true)

# Nuclei detection templates, so the first analysis does not pay for the download
RUN nuclei -update-templates || true

WORKDIR /app
COPY engine/requirements.txt engine/requirements.txt
RUN pip install --no-cache-dir -r engine/requirements.txt
COPY . /app

ENV PROWL_HOST=0.0.0.0 \
    PROWL_PORT=8787 \
    PROWL_PROXY_PORT=8888
EXPOSE 8787 8888
WORKDIR /app/engine
CMD ["python", "main.py"]

# Notes:
# - nuclei downloads its templates on first run (a few hundred MB).
# - WPScan (Ruby) and OWASP ZAP (Java) are heavier and left out of the base image;
#   add them later if you want their specific coverage.
