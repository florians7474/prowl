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

# Metasploit Framework, built from source so it installs cleanly on this Debian base.
# The Rapid7 omnibus installer adds an apt repo that does not resolve on Debian trixie;
# the from-source route (Ruby + bundler, the same path the official Metasploit image
# uses) avoids any third-party repo and keeps the image self-contained. It powers the
# optional exploitation brick (Pounce). This is the heavy part of the build (native gem
# compilation) and adds roughly 2 GB; everything else works without it.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ruby ruby-dev build-essential patch pkg-config \
      libpq-dev libpcap-dev libsqlite3-dev libffi-dev libssl-dev \
      libxml2-dev libxslt1-dev zlib1g-dev \
    && git clone --depth 1 https://github.com/rapid7/metasploit-framework.git /opt/metasploit-framework \
    && cd /opt/metasploit-framework \
    && gem install --no-document bundler \
    && bundle config set --local without 'development test' \
    && bundle install \
    && for b in msfconsole msfvenom msfrpcd msfdb msfd; do \
         ln -sf /opt/metasploit-framework/$b /usr/local/bin/$b; \
       done \
    && rm -rf /var/lib/apt/lists/*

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
    PROWL_PROXY_PORT=8888 \
    MSF_RPC_PORT=55553
EXPOSE 8787 8888
RUN chmod +x /app/docker-entrypoint.sh
WORKDIR /app/engine
CMD ["/app/docker-entrypoint.sh"]

# Notes:
# - nuclei downloads its templates on first run (a few hundred MB).
# - Metasploit runs as a local RPC daemon (msfrpcd on localhost) started by the
#   entrypoint; the engine drives it over RPC so an exploit session stays alive.
#   Nothing fires without the explicit per-step confirmations in the UI.
# - WPScan (Ruby) and OWASP ZAP (Java) are heavier and left out of the base image;
#   add them later if you want their specific coverage.
