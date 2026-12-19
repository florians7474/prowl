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
    go install github.com/ffuf/ffuf/v2@latest && \
    go install github.com/owasp-amass/amass/v4/cmd/amass@master

# ---- Stage 2: runtime ----
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates curl gnupg nikto hydra \
    && rm -rf /var/lib/apt/lists/*

# Metasploit Framework, installed straight into the image (the Rapid7 omnibus
# installer adds the apt repo and pulls Ruby and the framework). It powers the
# optional exploitation brick (Pounce); msfrpcd ships with it.
RUN curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb \
      -o /tmp/msfinstall && \
    chmod 755 /tmp/msfinstall && \
    /tmp/msfinstall && \
    rm -f /tmp/msfinstall && \
    rm -rf /var/lib/apt/lists/*

# sqlmap (Python), exposed as a simple `sqlmap` command
RUN git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap && \
    printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap && \
    chmod +x /usr/local/bin/sqlmap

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
    MSF_RPC_HOST=127.0.0.1 \
    MSF_RPC_PORT=55553
EXPOSE 8787 8888
RUN chmod +x /app/docker-entrypoint.sh
WORKDIR /app/engine
CMD ["/app/docker-entrypoint.sh"]

# Notes:
# - nuclei downloads its templates on first run (a few hundred MB).
# - Metasploit is bundled for the Pounce exploitation brick; msfrpcd only starts
#   when MSF_RPC_PASS is set, and binds to localhost inside this container.
# - WPScan (Ruby) and OWASP ZAP (Java) are heavier and left out of the base image;
#   add them later if you want their specific coverage.
