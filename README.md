# smartgre

A smart multi-path tunnel between two Linux servers. One TUN device (`sgre0`) carries any IP traffic
(TCP, UDP, ICMP) over up to six paths at the same time: IPv4/IPv6 × GRE (protocol 47) / UDP / TCP.

* **flow split** (default): every connection stays on one path (like ECMP) - no reordering, best for TCP.
  **packet split**: packets alternate between paths (single UDP flows).
* **duplicate mode**: when probe loss is high (or forced) each packet is sent on two paths and the receiver
  de-duplicates - random loss disappears.
* paths that stop answering (blocked protocol, wrong MTU, dead route) are taken out automatically and come back by themselves.
* `sgre` is the manager: menu, port-forward table (iptables is generated for you), tests, statistics, doctor.

```
 clients ──▶ gateway (public ports, iptables DNAT) ══ smartgre tunnel ══▶ exit server (services)
```

## Install (both servers)

```bash
git clone <your private repo> smartgre && cd smartgre
sudo bash install.sh          # installs build deps (cargo), builds, installs sgre + systemd units, runs the wizard
```

On the first server the wizard prints a token. On the second server:

```bash
sudo bash install.sh --yes    # install only
sudo sgre import sgre1:...    # takes the peer addresses/paths/MTU from the token, asks for this server's own IPs
```

Upgrade later with `sgre update` (or `git pull && sudo bash install.sh --upgrade`). Upgrades **never restart** the
running tunnel; restart at a quiet moment with `sgre restart`.

## Daily use

```
sgre                       menu (dashboard, forwards, settings, service, tests, traffic, doctor)
sgre status | watch        health of every path, rate, totals
sgre fw add NAME tcp|udp|both PUBLIC_PORT DEST_IP DEST_PORT     # e.g. sgre fw add france both 15443 10.99.0.2 37806
sgre fw list | del NAME | toggle NAME | apply | import
sgre set MTU 1320          # SETTINGS: ROLE TUN_ADDR PEER_TUN LOCAL4 LOCAL6 PEER4 PEER6 PORT PATHS SPLIT MODE MTU EXTRA_ARGS PUBLIC_IP
sgre test mtu              # measures the real path MTU and suggests the tunnel MTU
sgre test iperf | ping | services
sgre traffic               # totals, peak, p95 for 1 h / 24 h / 7 d
sgre doctor                # checks everything
sgre backup | restore FILE | uninstall [--purge]
```

### Port forwards without touching iptables

`sgre` owns three iptables chains (`SGRE_PRE`, `SGRE_POST`, `SGRE_MSS`, plus `SGRE_FWD` if your FORWARD policy is DROP).
Everything else in your firewall is left alone. Rules are re-applied at boot by `smartgre-fw.service`.
Existing hand-written DNAT rules towards the tunnel are adopted with `sgre fw import` (it backs up the old rules first).

## Notes

* Two things must match on both servers: `PATHS`, `PORT`, `MTU` (`sgre token` / `sgre import` keeps them in sync).
* Open the tunnel port (UDP+TCP) and allow GRE (IP protocol 47) from the other server in any firewall.
* The real path MTU matters: packets larger than the path MTU can disappear silently. Probes are padded to full
  size so a path that cannot carry full packets is marked DOWN instead of black-holing traffic.
* **There is no authentication or encryption yet.** Anyone able to spoof the peer address can inject packets.
  Do not carry sensitive plaintext; add IPsec/WireGuard/TLS inside or restrict the ports by source address.
* Only `/proc/net/dev` counters of the tunnel interface are used for statistics (a 30 s logger writes `/var/lib/smartgre/rate.log`).

## Layout

```
src/main.rs            the daemon (Rust, no external crates)
sgre                   management CLI (bash)
install.sh             installer / upgrader
systemd/               smartgre.service, smartgre-fw.service, smartgre-rate.service
publish-github.sh      create a private GitHub repo from this directory
```
Config: `/etc/smartgre/smartgre.conf` · forwards: `/etc/smartgre/forwards.tsv` · live status: `/run/smartgre/status`.
