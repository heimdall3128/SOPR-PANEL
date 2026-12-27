# Changelog

All notable changes to **Over-Panel** are documented in this file.

## [v1.6.0] - 2026-12-28
- **Look:** a calm glass design in all six themes, a floating side menu with its own search, languages and pages, new login pages for the panel, the reseller portal and the sales bot.
- **Overview:** live state of Xray with a beating mark, rebuilt charts and tiles.
- **Inbounds and clients:** separate, tidy lists; online clients beat; one window for tunnel addresses, with a mark on the row and all addresses on hover.
- **Domains and SSL:** rebuilt page with the state of each address, precise reasons when a certificate is not issued, and a DNS guide. Certificates renewed by the system are now loaded by nginx, a removed subscription domain is really removed, and the page works on Python 3.12.
- **WARP:** a page of its own with one switch: all traffic or only chosen sites, a new exit address by hand or on a schedule, WARP+ key, live state and response time. If WARP drops, users stay connected directly. Devices no longer in use are signed off at Cloudflare, so a WARP+ key does not run out of its five places.
- **Traffic multiplier:** is applied to clients now (its tables were never created before).
- **Over-Tun:** new creation page with steps and exact errors, survives a lost connection, picks a free port, checks what it downloads.
- **Direct and gaming:** one page to add a server and to follow it.
- **Sales bot:** gone through button by button as owner, sub-admin, agent and customer, with test purchases of every protocol. All channels of a forced join are shown in one message. Links come from the panel itself, so WebSocket, REALITY, Shadowsocks, Hysteria and WireGuard services connect, and WireGuard services sold earlier are repaired on their own. Moving a service to another server, unlimited plans, gifts for everybody, tickets, the backup of a panel and the look-up of a service by its link work. A panel that does not answer no longer costs a customer money or a service, and nobody can press the buttons of somebody else's service. A paid invoice is delivered even if the page was closed. The web panel of the bot has a private address.
- **Reseller API:** a reseller can connect his own sales bot. The bot adds a server of the 3x-ui kind with the address and the key from the new page in the portal; a simple JSON API is there as well. A reseller sees only his own clients, his limits stay in force, and the owner can close the API for each reseller. Work of a reseller no longer restarts Xray.
- **Languages:** panel, reseller portal and sales bot in more languages, right-to-left where needed.
- **Security:** the address that tells who is online answered without a login and gave away client names and subscription links; the traffic multiplier accepted forged headers. Both now ask the panel whether the visitor is signed in, also below a secret base path.
- **Xray stays up:** one inbound with a missing certificate or a wrong key kept Xray from starting and took every user offline. The inbound at fault is now found and switched off, the rest stay connected, and a card in the panel says why.
- **Shadowsocks 2022:** a client that is also on Trojan or TUIC, or was made by a reseller, could get a key of the wrong length that stopped Xray. Every client now has one valid key for all its inbounds. Over mKCP the port is no longer shared with its own UDP listener.
- **MTProto:** the helper program was missing from the package, so these inbounds never answered. It is fetched once, checked and started when it is needed.
- **Speed:** an open panel moved one menu button six times a second for ever and went through the whole page each time. That is gone, parts of a page share one answer from the server, and browsers keep the big script.
- **Phones:** the page no longer jumps to the top, keeps its place when a window opens, and long windows scroll with the finger.
- **Settings:** the language box works again, and saving no longer switches the automatic address change of WARP off.
- **Overview:** a server without swap says so; the buttons no longer run over the version mark on laptops.
- **Tunnel addresses** follow an inbound that gets another port, but only those that showed the old one.
- **Reseller portal on phones:** the menu no longer stays half open in English, Turkish, Russian and Chinese.
- **Repository:** files are sorted into folders. Installing and updating work with the same commands as before, and `install.sh v1.5.0` now installs exactly that release.

## [v1.5.0] - 2026-12-17
- **Traffic multiplier:** background worker and dynamic base path handling fixed.
- **Subscription page:** a crash with some brandings and themes is fixed, so figures, timers and configs load.
- **Reseller portal:** table and card views, the QR section and bulk selection work again.
- **Gaming tunnels:** `--fix-gro` is switched on by itself, offloading stays off after a restart and the kernel WireGuard is kept in step.

## [v1.4.0] - 2026-12-15
- Faster interface, a cleaner resellers page and the API pages.

## [v1.3.0] - 2026-12-13
- **Core Version & Update Fix:** Patched core Go binary version string (`over-panel -v` & API) to `1.3.0` so panel upgrades accurately report `v1.3.0` across all ports, domains, and sidebar menus.
- **Subscription Duplication Fix (4 -> 8 Configs):** Scoped `sub_extras_lookup` in `overpanel-reseller.py` to WireGuard/AmneziaWG/SOCKS5 only and hardened `sub_page.html` deduplication to eliminate duplicate/broken `127.0.0.1` entries.
- **Domains & SSL Studio Fix:** Captured `apt-get` output in `overpanel-domains.py` to prevent JSON corruption, added IPv6 host-capability checks, detached the final Nginx reload so HTTP responses never drop mid-flight, and added top-level JSON error handling.
- **Performance & Cache:** Retained SQLite WAL/cache tuning, Nginx Keep-Alive/Gzip optimizations, and bumped badge asset cache-buster to `v=28`.

## [v1.2.0] - 2026-12-12
- **Database and proxy:** SQLite WAL and cache tuning, connection reuse, compression and caching in nginx.
- **Interface:** pages no longer stack while moving around, and the menu keeps its state.

## [v1.0.0] - 2026-12-06
- **Core Xray-Core Suite:** Support for VLESS (REALITY / XTLS-Vision / XHTTP / WS / gRPC), VMess, Trojan, Shadowsocks 2022, WireGuard, AmneziaWG, Hysteria2, and TUIC v5.
- **Over-Tun v6.0 Studio:** Built-in low-latency multi-server gaming tunnel studio with live latency/throughput testing and spoof controls.
- **Smart Direct & Gaming:** Instant WireGuard/AmneziaWG `.conf` generation and 3-minute auto-heal watchdog (`overpanel-direct-watch.timer`).
- **Reseller Portal (`/reseller`):** Multi-reseller management with quota & expiry enforcement, 2FA, and per-reseller subscription branding.
- **Owner Sub Customizer (`/panel/sub-customizer`):** Live mobile/desktop preview, 6 subscription themes, Telegram support & channel links, notice banner, QR visibility, and custom footer.
- **Support & Wallets (`/panel/support`):** Dedicated support & crypto wallet page (`TON`, `TRX`, `USDT TRC20`, `BNB BEP20`) with QR codes and receipt delivery to `@it4ebii`.
- **Performance & UI:** Go in-memory sub-page & SHA-256 session caching, SQLite WAL + memory pragmas, 6 themes (including Ivory light theme), and 10 languages.
