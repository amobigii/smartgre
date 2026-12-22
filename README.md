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

## Many foreign servers on one Iran server

Run **Setup Iran** again (or answer *yes* to "Add another foreign server?"). Every foreign server is its own
**tunnel** with a name, interface (`sg-NAME`), network, port, service (`smartgre@NAME`) and port forwards.
Adding or removing one never touches the others. Public ports are unique across all tunnels.
The tunnel number (network `10.99.N.0/30`, port `33675+N`) is derived from the two public IPs, so both sides agree
without typing it.

```
sgre tunnels                       all tunnels, state, paths, traffic
sgre status -t france              one tunnel in detail
sgre restart -t nl                 or: sgre restart all
sgre fw add web tcp 8080 10.99.N.2 80 -t nl
sgre remove nl
```

## Manage

`sgre` → **3) Tunnels / Manage**: live status, port forwards (iptables is generated for you), tunnel settings, service control,
tests (ping, path-MTU, iperf, services), traffic statistics, doctor. Everything is also a command:

```
sgre status | watch            sgre fw add NAME tcp|udp|both PORT DEST_IP DEST_PORT
sgre fw list|del|toggle|import sgre test mtu|iperf|ping|services
sgre traffic                   sgre doctor
sgre set KEY VALUE             sgre backup | restore FILE | update | uninstall [--purge]
```

Upgrading never restarts running tunnels; restart at a quiet moment with `sgre restart all`.
An old hand-made `smartgre.service` is imported automatically; hand-written DNAT rules towards the tunnel are adopted
with `sgre fw import` (old rules are backed up first).

## Notes

* Open each tunnel's port (UDP+TCP, shown during setup) and allow GRE (IP protocol 47) between the two servers.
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
Per tunnel: `/etc/smartgre/tunnels/NAME.conf`, `NAME.forwards.tsv` · live status `/run/smartgre/NAME.status`.
Installations older than 1.2 are moved to a tunnel called `main` automatically; it keeps running and switches to
`smartgre@main` at its next restart.
Developing from a clone: `sudo bash install.sh --build` builds from source instead of using `dist/`.
