# API and addresses

- **Main Panel UI & API:** Configured via panel port and `webBasePath` (`/panel/...`, `/panel/api/...`).
- **Reseller Portal:** `/reseller` (with `/reseller/sub-preview` live preview).
- **Owner Subscription Customizer:** `/panel/sub-customizer` (and `/panel/domains-branding`).
- **Smart Direct & Over-Tun Studios:** Integrated inside the Over-Panel management studio and CLI (`over-panel`, `over-tun`).
- **Support & Crypto Wallets:** `/panel/support`.

## Reseller API

Base address: `https://<panel or reseller domain>/reseller/<address>/api`. The key is made by the reseller in the portal (page "Connect a bot (API)") and is shown once.

**A bot made for 3x-ui:** add a server of the 3x-ui kind with the base address, the reseller's user name and the API key as password. Only plans on a shared port work, because a reseller cannot make inbounds.

**Own program:** send the key as `Authorization: Bearer <key>`.

| Request | What it does |
| --- | --- |
| `GET /v1/me` | limits and use of the reseller |
| `GET /v1/inbounds` | inbounds he may sell on |
| `GET /v1/clients` | his clients with their traffic |
| `POST /v1/clients` | new client |
| `GET`, `PATCH`, `DELETE /v1/clients/<name>` | one client |

240 requests a minute; twenty wrong keys lock the sender out for ten minutes.
