#!/usr/bin/env bash
# server-check.sh: read-only safety check for an Ubuntu or Debian server that runs apps in Docker.
# It changes nothing. Each line is PASS, FAIL or SKIP; the exit code is the number of FAILs.
#   sudo bash server-check.sh                      checks the server
#   sudo bash server-check.sh example.com          also checks HTTPS on that domain
#   sudo bash server-check.sh example.com --local  tests the domain against this machine itself (before DNS points here)
DOMAIN=${1:-}; LOCAL=${2:-}; n=0
[ "$(id -u)" = 0 ] || { echo "Run it with sudo: several checks need to read system settings."; exit 99; }
ok() { echo "PASS  $1"; }; no() { echo "FAIL  $1"; n=$((n + 1)); }; skip() { echo "SKIP  $1"; }
have() { command -v "$1" >/dev/null 2>&1; }

# 1. firewall
if have ufw; then
  s=$(ufw status verbose 2>/dev/null)
  if echo "$s" | grep -q "Status: active" && echo "$s" | grep -q "deny (incoming)"; then ok "the firewall is on and denies incoming by default"; else no "the firewall (ufw) is off or does not deny incoming by default"; fi
elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then ok "a firewall (firewalld) is running; its rules were not read"
elif have nft && nft list ruleset 2>/dev/null | grep -q "policy drop"; then ok "a firewall (nftables) drops by default"
else no "no firewall found (ufw, firewalld or an nftables drop policy)"; fi

# 2. what listens on the network
SSH_PORTS=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | tr '\n' '|'); SSH_PORTS=${SSH_PORTS:-22|}
L=$(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -v -E '^(127\.|\[::1\]|\[::ffff:127\.)' | sed -E 's/.*:([0-9]+)$/\1/' | sort -un)
EXTRA=$(echo "$L" | grep -v -x -E "${SSH_PORTS}80|443" | tr '\n' ' ')
if [ -z "${EXTRA// /}" ]; then ok "only SSH, 80 and 443 listen on the network"; else no "other ports listen on the network: $EXTRA(each one is reachable unless a firewall outside this server blocks it)"; fi

# 3 and 4. Docker
if have docker && docker info >/dev/null 2>&1; then
  P=$(docker ps --format '{{.Names}} {{.Ports}}' | grep -E '(0\.0\.0\.0|\[::\]):[0-9]+->' | grep -v -E '(0\.0\.0\.0|\[::\]):(80|443)->(80|443)/' | awk '{print $1}' | sort -u | tr '\n' ' ')
  P2=$(docker ps --format '{{.Names}} {{.Ports}}' | grep -o -E '(0\.0\.0\.0|\[::\]):[0-9]+->' | grep -v -E ':(80|443)->' | sort -u | tr '\n' ' ')
  if [ -z "${P2// /}" ]; then ok "no container publishes a port to the internet except 80 and 443"; else no "containers publish ports that skip the ufw firewall: $P2(Docker writes its own firewall rules, so ufw does not block these)"; fi
  if ss -ltnH | awk '{print $4}' | grep -q -E ':(2375|2376)$'; then no "the Docker control port (2375 or 2376) is open: anyone who reaches it controls this server"; else ok "the Docker control port is not open"; fi
  D=$(docker ps -a --format '{{.Names}} {{.State}}' | awk '$2!="running"{print $1}' | tr '\n' ' ')
  if [ -z "${D// /}" ]; then ok "every container is running"; else no "containers that are not running: $D"; fi
  R=""; for c in $(docker ps -q); do [ "$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$c")" = "no" ] && R="$R$(docker inspect -f '{{.Name}}' "$c" | tr -d /) "; done
  if [ -z "$R" ]; then ok "every running container restarts by itself after a crash or reboot"; else no "containers with no restart policy (they stay down after a reboot): $R"; fi
else skip "Docker is not installed or not running: the four container checks were not run"; fi

# 5 and 6. SSH
if have sshd; then
  if sshd -T 2>/dev/null | grep -qx "passwordauthentication no"; then ok "SSH refuses passwords (keys only)"; else no "SSH accepts passwords"; fi
  if sshd -T 2>/dev/null | grep -q -x -E "permitrootlogin (no|prohibit-password|without-password)"; then
    if sshd -T | grep -qx "permitrootlogin no"; then ok "SSH refuses root"; else no "SSH lets root log in with a key (use a named admin user and sudo instead)"; fi
  else no "SSH lets root log in"; fi
else skip "no SSH server found"; fi

# 7. brute-force guard
if have fail2ban-client && fail2ban-client status sshd >/dev/null 2>&1; then ok "fail2ban watches SSH"
elif have cscli && systemctl is-active --quiet crowdsec; then ok "CrowdSec is running"
else no "nothing blocks repeated SSH login attempts (fail2ban or CrowdSec)"; fi

# 8. automatic security updates
if grep -q -s 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/*periodic* 2>/dev/null && systemctl is-enabled unattended-upgrades >/dev/null 2>&1; then ok "security updates install by themselves"; else no "security updates are not installed automatically"; fi

# 9. a scheduled backup
B=$( { systemctl list-timers --all --no-legend 2>/dev/null; cat /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null | grep -v '^#'; ls /etc/cron.daily /etc/cron.weekly 2>/dev/null; } | grep -v -E 'dpkg-db-backup|e2scrub' | grep -i -E 'backup|restic|borg|rclone|duplic|pg_dump|rsnapshot' | head -1)   # dpkg-db-backup is Debian's own package-list copy, not a backup of your data
if [ -n "$B" ]; then ok "a scheduled backup job exists (whether it restores was NOT tested)"; else no "no scheduled backup job was found (timers and cron were searched for backup, restic, borg, rclone, pg_dump)"; fi

# 10. secrets files
W=$(find /opt /srv /root /home -maxdepth 4 -name '.env' -perm /004 2>/dev/null | head -5 | tr '\n' ' ')
if [ -z "$W" ]; then ok "no .env secrets file is readable by every user"; else no "secrets files readable by every user on the server: $W"; fi

# 11 and 12. housekeeping
if [ -f /var/run/reboot-required ]; then no "a reboot is waiting (an installed update is not active until then)"; else ok "no reboot is waiting"; fi
U=$(df -P / | awk 'NR==2{gsub("%","",$5); print $5}')
if [ "${U:-0}" -lt 90 ]; then ok "the system disk is ${U}% full"; else no "the system disk is ${U}% full"; fi

# 13. the domain
if [ -n "$DOMAIN" ] && have curl; then
  RES=(); [ "$LOCAL" = "--local" ] && RES=(--resolve "$DOMAIN:443:127.0.0.1" --resolve "$DOMAIN:80:127.0.0.1" -k)
  c=$(curl -s -m 15 -o /dev/null -w '%{http_code}' "${RES[@]}" "https://$DOMAIN/" || true)
  case "$c" in 2*|3*|401|403) ok "https://$DOMAIN answers (status $c)";; *) no "https://$DOMAIN does not answer (status $c)";; esac
  r=$(curl -s -m 15 -o /dev/null -w '%{http_code}' "${RES[@]}" "http://$DOMAIN/" || true)
  case "$r" in 301|302|307|308) ok "plain HTTP is redirected to HTTPS";; *) no "plain HTTP is not redirected to HTTPS (status $r)";; esac
else skip "no domain given: HTTPS was not checked"; fi

echo "$n check(s) failed"; exit $n
