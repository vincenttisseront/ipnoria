#!/usr/bin/env bash
# Batterie 54 (réel) — application en direct (0.28.0), de la console aux clients : console CONSTRUITE, PostgreSQL, ddibuntu-reload, « named » et « kea-dhcp4 »
# réels. Une modification est faite par l'API ; on mesure le délai jusqu'à ce qu'un vrai client DNS ou DHCP en voie l'effet, sans aucun déploiement.
# Doublures : « systemctl » (agit sur les deux processus) et l'unité .path (une boucle qui observe le marqueur). Demande root, une base de test
# (tools/setup-test-db.sh) et une console construite (tools/build-console.sh).
set -u
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
RELOAD="$RFS/usr/local/sbin/ddibuntu-reload"
for t in named rndc dig nsupdate tsig-keygen kea-dhcp4 python3 ip node curl psql; do command -v "$t" >/dev/null 2>&1 || { note "batterie non exécutable ici (outil absent : $t)"; finish; exit; }; done
[ "$(id -u)" -eq 0 ] || { ko "à lancer en root"; finish; exit; }
[ -f "$ROOT/webui/.output/server/index.mjs" ] || { note "console non construite (tools/build-console.sh) : batterie ignorée"; finish; exit; }
DBURL="${DDI_TEST_DBURL:-postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test}"
psql "$DBURL" -qc 'select 1' >/dev/null 2>&1 || { note "base de test absente (tools/setup-test-db.sh) : batterie ignorée"; finish; exit; }
if pgrep -x named >/dev/null || pgrep -x kea-dhcp4 >/dev/null; then note "named ou kea-dhcp4 déjà lancé sur cette machine : batterie ignorée"; finish; exit; fi
ip netns add ddilive54 2>/dev/null || { note "espaces de noms réseau indisponibles : batterie ignorée"; finish; exit; }

W="$(mktemp -d /srv/ddilive.XXXXXX)"; chmod 755 "$W"; IP=10.40.0.1; PORT=3501
mkdir -p "$W"/{gen,bind,kea,state,zones,bin} /run/named /run/kea /run/lock/kea /var/lib/kea /var/cache/bind /var/log/named
chown bind:bind "$W/zones" /run/named /var/cache/bind /var/log/named; chmod 750 /run/kea
DDNS_CREATED=0; RNDC_CREATED=0
cleanup() {
  for p in watch console named kea; do [ -f "$W/$p.pid" ] && kill "$(cat "$W/$p.pid")" 2>/dev/null; done; sleep 1
  for p in console named kea; do [ -f "$W/$p.pid" ] && kill -9 "$(cat "$W/$p.pid")" 2>/dev/null; done
  ip link del vlive54 2>/dev/null; ip netns del ddilive54 2>/dev/null
  [ "$DDNS_CREATED" = 1 ] && rm -f /etc/bind/ddi-ddns.key
  [ "$RNDC_CREATED" = 1 ] && rm -f /etc/bind/rndc.key
  [ -n "${DDI_TEST_KEEP:-}" ] || rm -rf "$W"
  rm -rf "$T_TMP" /run/kea/kea4-ctrl-socket* /var/lib/kea/kea-leases4-b54.csv*
}
trap cleanup EXIT
ip link add vlive54 type veth peer name vcli54 netns ddilive54; ip addr add $IP/24 dev vlive54; ip link set vlive54 up; ip -n ddilive54 link set lo up; ip -n ddilive54 link set vcli54 up
if [ ! -f /etc/bind/ddi-ddns.key ]; then mkdir -p /etc/bind; tsig-keygen -a hmac-sha256 ddi-ddns > /etc/bind/ddi-ddns.key; DDNS_CREATED=1; fi
if [ ! -f /etc/bind/rndc.key ]; then rndc-confgen -a -c /etc/bind/rndc.key >/dev/null 2>&1; RNDC_CREATED=1; fi
chgrp bind /etc/bind/ddi-ddns.key /etc/bind/rndc.key; chmod 640 /etc/bind/ddi-ddns.key /etc/bind/rndc.key
printf 'include "%s/named.conf.options";\ninclude "%s/named.conf.local";\n' "$W/bind" "$W/bind" > "$W/bind/named.conf"
cat > "$W/bin/systemctl" <<SH
#!/bin/bash
echo "\$*" >> "$W/systemctl.log"
alive() { [ -f "$W/\$1.pid" ] && grep -qE '^State:[[:space:]]+[A-Y]' "/proc/\$(cat "$W/\$1.pid")/status" 2>/dev/null; }
start_named() { setsid named -u bind -f -c "$W/bind/named.conf" >>"$W/named.log" 2>&1 9>&- & echo \$! > "$W/named.pid"; for _ in \$(seq 50); do rndc status >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
start_kea() { rm -f /run/kea/kea4-ctrl-socket*; KEA_LOCKFILE_DIR=/run/lock/kea KEA_PIDFILE_DIR=/run/kea setsid kea-dhcp4 -c "$W/kea/kea-dhcp4.conf" >>"$W/kea.log" 2>&1 9>&- & echo \$! > "$W/kea.pid"; for _ in \$(seq 50); do [ -S /run/kea/kea4-ctrl-socket ] && return 0; sleep 0.1; done; return 1; }
stop() { alive "\$1" && { kill "\$(cat "$W/\$1.pid")"; for _ in \$(seq 50); do alive "\$1" || break; sleep 0.1; done; }; rm -f "$W/\$1.pid"; }
case "\$*" in
  "is-active --quiet named") alive named ;;
  "is-active --quiet kea-dhcp4-server") alive kea ;;
  "reload named") alive named && rndc reload >/dev/null 2>&1 ;;
  "restart named") stop named; start_named ;;
  "reload-or-restart kea-dhcp4-server") stop kea; start_kea ;;
  "disable --now kea-dhcp4-server") stop kea ;;
  *) : ;;
esac
SH
chmod +x "$W/bin/systemctl"
# unité ddibuntu-reload.path + .service : observe le marqueur, lance root
( last=""; while :; do now="$(cat "$W/gen/.deployed" 2>/dev/null)"; if [ -n "$now" ] && [ "$now" != "$last" ]; then last="$now"
    env PATH="$W/bin:$PATH" DDI_GENERATED_DIR="$W/gen" DDI_BIND_ETC="$W/bind" DDI_ZONES_RUNTIME_DIR="$W/zones" DDI_KEA_ETC="$W/kea" DDI_STATE_DIR="$W/state" DDI_CLUSTER_DIR="$W/aucun" DDI_AD_DIR="$W/aucun" DDI_LOCK_FILE="$W/lock" bash "$RELOAD" >>"$W/reload.log" 2>&1; fi; sleep 0.05; done ) &
echo $! > "$W/watch.pid"
psql "$DBURL" -qc 'drop schema public cascade; create schema public' >/dev/null 2>&1
( cd "$ROOT/webui" && exec env NODE_ENV=production PORT=$PORT NITRO_HOST=127.0.0.1 DDI_TEST_MODE=1 DDI_COOKIE_SECURE=false DDI_DATABASE_URL="$DBURL" DDI_SECRET_KEY=cle-secrete-de-test-0123456789abcdefghij DDI_SETUP_TOKEN=jeton-de-test-0123456789abcdef \
    DDI_PBKDF2_ITERATIONS=2000 DDI_GENERATED_DIR="$W/gen" DDI_ZONES_RUNTIME_DIR="$W/zones" DDI_RELOAD_STATUS="$W/state/reload-status" node .output/server/index.mjs ) >"$W/console.log" 2>&1 &
echo $! > "$W/console.pid"
for _ in $(seq 100); do curl -fs "http://127.0.0.1:$PORT/api/health" >/dev/null && break; sleep 0.2; done

CSRF=""
api() { curl -s -b "$W/jar" -c "$W/jar" -X "$1" -H "x-csrf-token: $CSRF" -H 'content-type: application/json' "http://127.0.0.1:$PORT/api$2" ${3:+--data-binary "$3"}; }
get() { python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[int(k)] if isinstance(d,list) else (d or {}).get(k)
print("" if d is None else d)' "$1" 2>/dev/null; }
api POST /setup/admin '{"token":"jeton-de-test-0123456789abcdef","username":"admin","password":"Correct-Horse-Battery-9"}' >/dev/null
CSRF="$(api POST /auth/login '{"username":"admin","password":"Correct-Horse-Battery-9"}' | get csrf)"
q() { dig +short +tries=1 +time=2 @$IP "$@" 2>/dev/null; }
rpz_blocked() { dig +tries=1 +time=2 @$IP "$1" A | grep -qE '^(rules\.)?rpz.ddibuntu.local'; }
dhcp() { ip netns exec ddilive54 python3 "$ROOT/tests/dhcp_client.py" vcli54 "$1" | get ack.yiaddr; }
ms() { date +%s%3N; }
within() {   # within SECONDES "nom" commande... : l'effet doit être visible dans le délai ; le délai mesuré est affiché
  local s="$1" n="$2" t0="$T0"; shift 2
  while [ $(( $(ms) - t0 )) -lt $((s * 1000)) ]; do if "$@" >/dev/null 2>&1; then ok "$n ($(( $(ms) - t0 )) ms)"; return; fi; sleep 0.02; done
  ko "$n" "pas d'effet en ${s} s ; $(tail -n 3 "$W/reload.log" | tr '\n' ' ')"
}
is() { [ "$(q "$1" "$2")" = "$3" ]; }
result() { local r i=0; r="$(api GET "/system/live/$1")"; while [ $i -lt 100 ] && printf '%s' "$r" | grep -qE '"state":"(queued|applying)"'; do sleep 0.1; i=$((i + 1)); r="$(api GET "/system/live/$1")"; done; printf '%s' "$r"; }

echo "== Premier déploiement, par la console =="
api PUT /dns/settings "$(api GET /dns/settings | python3 -c 'import json,sys; d=json.load(sys.stdin); d["listenOn"]=["'$IP'"]; d["dnssecValidation"]="no"; print(json.dumps(d))')" >/dev/null
api PUT /dhcp/settings '{"interfaces":["vlive54"],"ddns":false,"lease":{"type":"memfile","name":"/var/lib/kea/kea-leases4-b54.csv"},"globalOptions":{}}' >/dev/null
api PUT /filter/settings '{"rpzEnabled":true,"rpzAction":"nxdomain","sinkhole4":"0.0.0.0","sinkhole6":"::"}' >/dev/null
Z="$(api POST /dns/zones '{"name":"lab.test","type":"primary","ddns_enabled":true}' | get id)"; R="$(api POST /dns/zones '{"name":"0.40.10.in-addr.arpa","type":"primary"}' | get id)"
for z in "$Z" "$R"; do api POST /dns/records "{\"zone_id\":$z,\"name\":\"@\",\"type\":\"NS\",\"rdata\":\"ns1.lab.test.\"}" >/dev/null; done; api POST /dns/records "{\"zone_id\":$Z,\"name\":\"ns1\",\"type\":\"A\",\"rdata\":\"$IP\"}" >/dev/null
S="$(api POST /ipam/subnets '{"cidr":"10.40.0.0/24","name":"Lab"}' | get id)"; D="$(api POST /dhcp/scopes "{\"subnet_id\":$S,\"lease_time\":3600,\"enabled\":true,\"options\":{}}" | get id)"; api POST "/dhcp/scopes/$D/pools" '{"start":"10.40.0.100","end":"10.40.0.200"}' >/dev/null
T0="$(ms)"; A="$(api POST /system/apply '{"deploy":true}')"; expect_eq "déployé" True "$(printf '%s' "$A" | get deployed)"
within 15 "zone servie" is ns1.lab.test A "$IP"
for _ in $(seq 100); do [ -f "$W/kea.pid" ] && [ -S /run/kea/kea4-ctrl-socket ] && break; sleep 0.1; done; KP="$(cat "$W/kea.pid")"; check "bail dans la plage" test "$(dhcp 02:40:00:00:00:01 | cut -d. -f4)" -ge 100
NDEP="$(psql "$DBURL" -Atc 'select count(*) from deployments')"

echo "== Filtrage =="
T0="$(ms)"; L="$(api POST /filter/rules '{"domain":"pub.example.com","action":"block"}' | get live.ticket)"; within 10 "domaine bloqué pour un client DNS" rpz_blocked pub.example.com
expect_eq "la console annonce « appliqué »" applied "$(result "$L" | get state)"
T0="$(ms)"; api POST /filter/rules '{"domain":"pub2.example.com","action":"block"}' >/dev/null; within 10 "un second, juste après" rpz_blocked pub2.example.com
T0="$(ms)"; api POST /cockpit/action '{"domain":"pub.example.com","action":"allow"}' >/dev/null; not_blocked() { ! rpz_blocked "$1"; }; within 10 "domaine autorisé" not_blocked pub.example.com
# précédence entre règles et listes, vérifiée sur BIND : le plus spécifique l'emporte
LP="$(api POST /filter/lists '{"name":"Prec","category":"ads","format":"domains","enabled":true}' | get id)"; T0="$(ms)"; api POST "/filter/lists/$LP/import" '{"content":"ads.grand.example\nmechant.example\n"}' >/dev/null
LQ="$(api POST /filter/lists '{"name":"Prec2","category":"ads","format":"domains","enabled":true}' | get id)"; api POST "/filter/lists/$LQ/import" '{"content":"sous.ok.mechant.example\n"}' >/dev/null; within 10 "liste importée en service" rpz_blocked www.mechant.example
api POST /filter/rules '{"domain":"grand.example","action":"allow"}' >/dev/null; T0="$(ms)"; api POST /filter/rules '{"domain":"ok.mechant.example","action":"allow"}' >/dev/null; within 10 "exception saisie sous un domaine d'une liste" not_blocked www.ok.mechant.example
for d in ads.grand.example x.ads.grand.example mechant.example sous.ok.mechant.example; do check "$d reste bloqué" rpz_blocked "$d"; done; for d in www.grand.example ok.mechant.example; do check "$d est autorisé" not_blocked "$d"; done

echo "== Adresses =="
T0="$(ms)"; L="$(api POST "/dhcp/scopes/$D/reservations" '{"mac":"02:40:00:00:00:02","ip":"10.40.0.20"}' | get live.ticket)"; expect_eq "réservation : « appliqué »" applied "$(result "$L" | get state)"; T1=$(( $(ms) - T0 ))
expect_eq "un vrai poste reçoit l'adresse réservée (appliqué en ${T1} ms)" 10.40.0.20 "$(dhcp 02:40:00:00:00:02)"; expect_eq "Kea n'a pas été arrêté" "$KP" "$(cat "$W/kea.pid")"
printf 'server %s\nzone lab.test\nupdate add portable.lab.test 300 A 10.40.0.150\nsend\n' "$IP" | nsupdate -k /etc/bind/ddi-ddns.key; check "nom reçu par mise à jour dynamique" is portable.lab.test A 10.40.0.150
T0="$(ms)"; L="$(api POST "/ipam/subnets/$S/addresses" "{\"ip\":\"10.40.0.30\",\"status\":\"used\",\"hostname\":\"web\",\"dns_zone_id\":$Z}" | get live.ticket)"; within 10 "adresse ajoutée dans l'IPAM : nom résolu (zone dynamique)" is web.lab.test A 10.40.0.30
within 10 "…et adresse inverse" is 30.0.40.10.in-addr.arpa PTR web.lab.test.; expect_eq "« appliqué »" applied "$(result "$L" | get state)"; check "nom reçu par mise à jour toujours servi" is portable.lab.test A 10.40.0.150
AID="$(psql "$DBURL" -Atc "select id from addresses where hostname = 'web'")"; T0="$(ms)"; api POST "/ipam/addresses/$AID/aliases" '{"name":"www"}' >/dev/null; aliased() { q www.lab.test A | grep -qx 10.40.0.30; }; within 10 "alias résolu" aliased
T0="$(ms)"; api POST "/ipam/addresses/$AID/release" '{"dns":true}' >/dev/null; within 10 "adresse libérée : nom retiré" is web.lab.test A ""

echo "== Ce que quelqu'un d'autre prépare n'est pas publié =="
api POST /dns/records "{\"zone_id\":$Z,\"name\":\"bascule\",\"type\":\"A\",\"rdata\":\"10.40.0.99\"}" >/dev/null
T0="$(ms)"; api POST "/ipam/subnets/$S/addresses" "{\"ip\":\"10.40.0.31\",\"status\":\"used\",\"hostname\":\"nas\",\"dns_zone_id\":$Z}" >/dev/null; within 10 "l'adresse ajoutée est résolue" is nas.lab.test A 10.40.0.31
expect_eq "l'enregistrement en préparation ne l'est pas" "" "$(q bascule.lab.test A)"; expect_eq "…et reste « à déployer »" True "$(api GET /system/config-generation | get pending)"
expect_eq "aucun déploiement complet n'a eu lieu" "$NDEP" "$(psql "$DBURL" -Atc 'select count(*) from deployments')"
T0="$(ms)"; api POST /system/apply '{"deploy":true}' >/dev/null; within 15 "déploiement : l'enregistrement préparé est publié" is bascule.lab.test A 10.40.0.99; check "…le nom reçu par mise à jour reste servi" is portable.lab.test A 10.40.0.150

if [ -n "${DDI_TEST_BIG:-}" ]; then
  echo "== Grandes listes de blocage ($DDI_TEST_BIG domaines) =="
  # importées coupées, par paquets de 500 000 (taille maximale d'un import), puis activées : la dernière met tout en service
  part=0; LI=""; left="$DDI_TEST_BIG"
  while [[ "$left" -gt 0 ]]; do
    n=$(( left > 500000 ? 500000 : left )); python3 - "$part" "$n" "$W/liste.json" <<'PY2'
import json, sys
p, n = int(sys.argv[1]), int(sys.argv[2])
json.dump({"content": "\n".join("d%d.p%d.liste%d.example" % (i, p, i % 997) for i in range(n))}, open(sys.argv[3], "w"))
PY2
    LI="$(api POST /filter/lists "{\"name\":\"Grande $part\",\"category\":\"ads\",\"format\":\"domains\",\"enabled\":false}" | get id)"; api POST "/filter/lists/$LI/import" "@$W/liste.json" >/dev/null
    left=$((left - n)); part=$((part + 1))
  done
  psql "$DBURL" -qc 'update block_lists set enabled = true'
  # une sonde interroge la console tout du long : la plus longue attente dit si elle a été figée
  ( m=0; while [[ ! -e "$W/sonde.fin" ]]; do s="$(ms)"; curl -fs "http://127.0.0.1:$PORT/api/health" >/dev/null; d=$(( $(ms) - s )); [[ "$d" -gt "$m" ]] && m="$d" && echo "$m" > "$W/sonde"; sleep 0.05; done ) & SONDE=$!
  T0="$(ms)"; L="$(api PUT "/filter/lists/$LI" "{\"name\":\"Grande $((part - 1))\",\"category\":\"ads\",\"format\":\"domains\",\"enabled\":true}" | get live.ticket)"; within 600 "listes en service" rpz_blocked d5.p0.liste5.example
  R="$(result "$L")"; for _ in $(seq 60); do printf '%s' "$R" | grep -qE '"state":"(queued|applying)"' || break; R="$(result "$L")"; done; expect_eq "« appliqué »" applied "$(printf '%s' "$R" | get state)"
  T0="$(ms)"; L="$(api POST /filter/rules '{"domain":"apres-liste.example.com","action":"block"}' | get live.ticket)"; within 60 "règle ajoutée ensuite" rpz_blocked apres-liste.example.com; expect_eq "« appliqué »" applied "$(result "$L" | get state)"
  T0="$(ms)"; L="$(api POST "/dhcp/scopes/$D/reservations" '{"mac":"02:40:00:00:00:03","ip":"10.40.0.21"}' | get live.ticket)"; expect_eq "réservation non ralentie par la liste" applied "$(result "$L" | get state)"; note "réservation appliquée en $(( $(ms) - T0 )) ms"
  expect_eq "rien d'autre à déployer que ce que la batterie a laissé" "$(api GET /system/config-generation | get pending)" "$(api GET /dashboard | get config.pending)"
  touch "$W/sonde.fin"; wait "$SONDE"; M="$(cat "$W/sonde")"
  if [[ "$M" -lt 1000 ]]; then ok "la console a toujours répondu (attente la plus longue : $M ms)"; else ko "la console a toujours répondu" "attente la plus longue : $M ms"; fi
  note "mémoire maximale de la console : $(( $(awk '/VmHWM/{print $2}' "/proc/$(pgrep -P "$(cat "$W/console.pid")" node || cat "$W/console.pid")/status") / 1024 )) Mo"
fi
finish
