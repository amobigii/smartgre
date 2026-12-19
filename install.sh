#!/usr/bin/env bash
# smartgre installer / upgrader.
#   sudo bash install.sh            first install (asks a few questions)
#   sudo bash install.sh --upgrade  build and install a new version, keep configuration, never restart
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
YES=0; NOBUILD=0
for a in "$@"; do
  case $a in --upgrade) ;; --yes|-y) YES=1;; --no-build) NOBUILD=1;; *) echo "unknown option $a"; exit 2;; esac
done
[ "$(id -u)" = 0 ] || { echo "Run as root:  sudo bash install.sh"; exit 1; }
say() { printf '\033[36m•\033[0m %s\n' "$*"; }

# ---- dependencies --------------------------------------------------------------------------
need=()
command -v iptables >/dev/null || need+=(iptables)
command -v ip       >/dev/null || need+=(iproute2)
command -v cargo    >/dev/null || [ "$NOBUILD" = 1 ] || need+=(cargo)
command -v ping     >/dev/null || need+=(iputils-ping)
if [ "${#need[@]}" -gt 0 ]; then
  command -v apt-get >/dev/null || { echo "Please install: ${need[*]} (only apt based systems are installed automatically)"; exit 1; }
  say "installing: ${need[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}"
fi
command -v iperf3 >/dev/null || say "optional: apt install iperf3  (for 'sgre test iperf')"

# ---- build ---------------------------------------------------------------------------------
if [ "$NOBUILD" = 0 ]; then
  say "building the daemon (about a minute on a small VPS)"
  (cd "$SRC" && cargo build --release --quiet)
fi
[ -x "$SRC/target/release/smartgre" ] || { echo "no binary: build failed"; exit 1; }

# ---- take over an old hand-made installation before the unit file is replaced ---------------
if [ ! -f /etc/smartgre/smartgre.conf ] && [ -f /etc/systemd/system/smartgre.service ] \
   && grep -q -- '--local4' /etc/systemd/system/smartgre.service; then
  say "found an old hand-made smartgre.service: importing its settings"
  SGRE_QUIET_MIGRATE=1 bash "$SRC/sgre" migrate || true
fi

# ---- files ---------------------------------------------------------------------------------
install -d /etc/smartgre /var/lib/smartgre
install -m 755 "$SRC/target/release/smartgre" /usr/local/bin/smartgre.new && mv -f /usr/local/bin/smartgre.new /usr/local/bin/smartgre
install -m 755 "$SRC/sgre" /usr/local/bin/sgre
install -m 644 "$SRC"/systemd/*.service /etc/systemd/system/
printf 'SRC=%s\nVERSION=%s\n' "$SRC" "$(/usr/local/bin/smartgre --version | awk '{print $2}')" >/etc/smartgre/install.info
systemctl daemon-reload

# ---- configuration -------------------------------------------------------------------------
if [ -f /etc/smartgre/smartgre.conf ]; then
  /usr/local/bin/sgre --quiet regen     # rewrite the daemon environment file (new options) without touching the running process
  systemctl enable smartgre smartgre-rate >/dev/null 2>&1 || true
  [ "$(/usr/local/bin/sgre get ROLE)" = gateway ] && systemctl enable smartgre-fw >/dev/null 2>&1 || true
  systemctl start smartgre-rate >/dev/null 2>&1 || true
  echo
  say "upgrade finished. The running tunnel was NOT restarted (that would drop connections)."
  say "Restart at a quiet moment with:  sgre restart"
  if [ "$(/usr/local/bin/sgre get ROLE)" = gateway ] && /usr/local/bin/sgre doctor 2>/dev/null | grep -q 'sgre fw import'; then
    say "manual iptables rules towards the tunnel were found: adopt them with  sgre fw import"
  fi
else
  echo
  if [ "$YES" = 1 ]; then say "installed. Configure with:  sgre setup"; else /usr/local/bin/sgre setup; fi
fi
echo
say "done. Open the manager any time with:  sgre"
