# Guide

[English](guide.md) | [فارسی](guide.fa.md) | [Back to the project](../README.md)

## Certificates and domains

Open **Domains & SSL** in the panel. The panel, the reseller portal, the subscription links and the sales bot can each have a domain.

1. Point the `A` record of the domain to the server. If it is on Cloudflare, switch the proxy off while the certificate is issued.
2. Keep port `80` free or served by nginx.
3. Enter the domain and press the button. If a certificate is not issued, the page says why.

Certificates renew on their own. The installer and the `over-panel` menu can also get one with Let's Encrypt, stored in `/root/cert/<domain>/`.

To make one by hand:

```sh
apt-get install certbot -y
certbot certonly --standalone --agree-tos --register-unsafely-without-email -d example.com
```

## A particular version

```sh
bash <(curl -Ls https://raw.githubusercontent.com/heimdall3128/SOPR-PANEL/main/install.sh) v1.5.0
```

Clients and settings are kept. See the [base package source](https://github.com/heimdall3128/SOPR-PANEL/blob/main/docs/base-repository.txt).

## nginx in front of the panel

```nginx
location / {
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Range $http_range;
    proxy_set_header If-Range $http_if_range;
    proxy_redirect off;
    proxy_pass http://127.0.0.1:2053;
}
```

Use the port of your panel. For subscription links under `/sub`, repeat the block with `location /sub` and make sure the path in the panel settings is the same.

## Services

| Command | What it shows |
| :-- | :-- |
| `systemctl status over-panel` | the panel |
| `systemctl status overpanel-online-api` | online state, reseller portal and API |
| `systemctl status overpanel-direct-watch.timer` | repair of direct tunnels every three minutes |
| `systemctl status overpanel-iplimit.timer` | IP limits |

## Systems

Ubuntu 20.04, 22.04 and 24.04, Debian 11 and 12, on amd64. There is no arm64 package yet.
