# Deployment

Prowl is self-contained: one container holds the engine and the open source tools
it drives. Run it on any Linux host (a server, a VM, an LXC with Docker). The web
interface is for operators only, so keep the host on a private network and never
expose the port to the internet.

## Run with Docker

```bash
git clone https://github.com/florians7474/prowl.git
cd prowl
docker compose up -d --build
```

The first build compiles the Go tools and may take a few minutes. Then open
`http://<host-ip>:8787` from a machine on the same private network.

To confirm the engine sees its tools, open `http://<host-ip>:8787/api/tools`, or
read the "detection" and "tool(s) active" line shown after an analysis.

## Routing outbound traffic through a VPN

Prowl's own interface stays on your LAN, but the traffic it sends to a target goes
out through the host's default route. To make targets see a VPN exit address instead
of your real one, run Prowl on a host whose default gateway is your VPN gateway:

- Keep the interface reachable on the LAN (same-subnet access needs no gateway).
- Set the host's default gateway to your VPN gateway and its DNS accordingly.

Any network-level VPN with a kill switch works; Prowl needs no VPN configuration of
its own.

## Updating

```bash
cd prowl
git pull
docker compose up -d --build
```

## Heavier, optional tools

The base image ships the core toolset (webanalyze, httpx, katana, nuclei, ffuf,
subfinder, dnsx, sqlmap). Two heavier tools are left out to keep the image lean and
can be added when their coverage is wanted:

- **WPScan** (Ruby) for deep WordPress checks
- **OWASP ZAP** (Java) as an additional scanning backend

## Without Docker

Prowl also runs directly with Python (`engine/README` path: `pip install -r
engine/requirements.txt` then `python engine/main.py`). Any of the external tools it
finds on `PATH` are used automatically; the rest fall back to the built-in baseline.
