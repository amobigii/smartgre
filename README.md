# smartgre

A smart multi-path tunnel between two Linux servers (typically an **Iran gateway** and a **foreign exit** server).
One TUN device carries any IP traffic (TCP, UDP, ICMP) over several paths at the same time:
IPv4/IPv6 × GRE (protocol 47) / UDP / TCP. Paths that stop working (blocked protocol, wrong MTU, dead route) are
dropped automatically and come back by themselves.

```
 users ──▶ Iran gateway (public ports) ══ smartgre tunnel ══▶ foreign server (your services)
```

## Install (as root, on both servers)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/amobigii/smartgre/main/install.sh)
```

It prints a few `[*]` lines, installs the static daemon and the `sgre` manager, and opens the menu.
(No compiler, no package noise: anything noisy goes to `/var/log/smartgre-install.log`.)

## Connect the two servers

```
 sgre
  1) Setup Iran (gateway)    ← on the Iran server
  2) Setup Kharej (exit)     ← on the foreign server
```

**Iran server – option 1** asks only:
1. this server's IP (detected, press Enter),
2. the foreign server's IP,
3. the **incoming** port(s) users connect to, and the **outgoing** port(s) of the service on the foreign server
   (`443` → `37806`, or lists like `443,8443` → `37806,37807`),
4. whether UDP is carried too.

**Foreign server – option 2** asks: this server's IP, the Iran server's IP, and the port(s) of your service.
Both sides connect by themselves; the tunnel network (`10.99.N.0/30`) is chosen automatically.

Prefer not to type the second side? Iran prints a **setup link**; on the foreign server run

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/amobigii/smartgre/main/install.sh) link 'sgre1:...'
```

(or paste it in `sgre` → *Setup Kharej* → *2*). The link carries every setting.

## Manage

`sgre` → **3) Manage**: live status, port forwards (iptables is generated for you), tunnel settings, service control,
tests (ping, path-MTU, iperf, services), traffic statistics, doctor. Everything is also a command:

```
sgre status | watch            sgre fw add NAME tcp|udp|both PORT DEST_IP DEST_PORT
sgre fw list|del|toggle|import sgre test mtu|iperf|ping|services
sgre traffic                   sgre doctor
sgre set KEY VALUE             sgre backup | restore FILE | update | uninstall [--purge]
```

Upgrading never restarts the running tunnel; restart at a quiet moment with `sgre restart`.
An old hand-made `smartgre.service` is imported automatically; hand-written DNAT rules towards the tunnel are adopted
with `sgre fw import` (old rules are backed up first).

## Notes

* Open the tunnel port (UDP+TCP, default 33675) and allow GRE (IP protocol 47) between the two servers.
* The path MTU matters: probes are padded to full size, so a path that cannot carry full packets is marked DOWN
  instead of silently black-holing traffic. `sgre test mtu` measures it and suggests the tunnel MTU.
* **No authentication or encryption yet.** Anyone able to spoof the peer address can inject packets.
  Do not carry sensitive plaintext; restrict the ports by source address.

## For maintainers

```
src/main.rs           the daemon (Rust, no crates)        dist/        prebuilt static daemon + SHA256SUMS
sgre                  management CLI (bash)                tools/release.sh   rebuild dist/ (run before every commit)
install.sh            installer / upgrader                 systemd/     service units
```
Config `/etc/smartgre/smartgre.conf` · forwards `/etc/smartgre/forwards.tsv` · live status `/run/smartgre/status`.
Developing from a clone: `sudo bash install.sh --build` builds from source instead of using `dist/`.
