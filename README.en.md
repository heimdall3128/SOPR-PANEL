# SO PANEL

[فارسی](README.md) · [Server guide](docs/guide.md) · [API](docs/API.md) · [License](LICENSE)

Manage Xray inbounds, traffic quotas, devices, subscription links, resellers and Telegram sales from one dashboard. Choose Neon Pulse or six other themes.

![SO PANEL Neon Pulse design concept](docs/images/so-neon.png)

*Design preview with sample data. The installed layout may differ.*

## Network tools

- In the WireGuard tunnel address dialog, select **SO Game profile**, enter comma-separated game server IPv4 addresses and select a single-peer configuration. The browser exports a private so-game.conf file. Only those hosts use the tunnel. DNS stays on the normal system route.
- The server benchmark distinguishes ICMP round trips from TCP connection times. Missing loss and jitter data remain unknown. In-game latency depends on the full route.
- Direct monitoring shares checks for identical SNI destinations, retains 20 samples per watched inbound and waits ten minutes after a successful failover before switching again.

## Install

Review [install.sh](install.sh) before running as root on a fresh amd64 Ubuntu 20.04+ or Debian 11+ test server. Omit the version argument for the SO interface. The installer uses a [base binary package](docs/base-repository.txt) and prints login details at completion.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/heimdall3128/SOPR-PANEL/main/install.sh)
```

## Update

Back up the database and settings before updating. Existing service paths and the over-panel and over-tun commands remain compatible.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/heimdall3128/SOPR-PANEL/main/update.sh)
```
