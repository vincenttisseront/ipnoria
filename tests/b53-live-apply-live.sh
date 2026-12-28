#!/usr/bin/env bash
# Batterie 53 (réel) — application en direct (0.28.0), côté root : ddibuntu-reload sur un vrai « named » et un vrai « kea-dhcp4 ».
# Une petite modification ne doit relire que ce qui change : ni Kea arrêté pour une règle de filtrage, ni BIND relu pour une réservation ; une zone
# dynamique (DDNS) publie l'écart sans perdre les noms reçus par mise à jour ; deux dépôts rapprochés sont tous deux appliqués.
# « systemctl » est une doublure qui agit sur ces deux processus ; tout le reste (rndc, sondes, contrôles) est réel. Demande root.
set -u
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
RELOAD="$RFS/usr/local/sbin/ddibuntu-reload"
for t in named named-checkconf named-compilezone rndc dig nsupdate tsig-keygen kea-dhcp4 python3 ip; do command -v "$t" >/dev/null 2>&1 || { note "batterie non exécutable ici (outil absent : $t)"; finish; exit; }; done
[ "$(id -u)" -eq 0 ] || { ko "à lancer en root"; finish; exit; }
getent passwd bind >/dev/null || { note "compte « bind » absent : batterie non exécutable"; finish; exit; }
if pgrep -x named >/dev/null || pgrep -x kea-dhcp4 >/dev/null; then note "named ou kea-dhcp4 déjà lancé sur cette machine : batterie ignorée (elle utilise leurs dossiers d'exécution)"; finish; exit; fi

W="$(mktemp -d /srv/ddilive.XXXXXX)"; chmod 755 "$W"
IP=127.0.5.1; CLI=127.0.5.2; RELAY=10.30.0.1
mkdir -p "$W"/{gen/zones,bind,kea,state,zones,bin} /run/named /run/kea /run/lock/kea /var/cache/bind
chown bind:bind "$W/zones" /run/named /var/cache/bind; chmod 750 /run/kea
DDNS_CREATED=0; RNDC_CREATED=0
stop_all() { for p in named kea; do [ -f "$W/$p.pid" ] && kill "$(cat "$W/$p.pid")" 2>/dev/null; done; sleep 1; for p in named kea; do [ -f "$W/$p.pid" ] && kill -9 "$(cat "$W/$p.pid")" 2>/dev/null; done; }
cleanup() {
  stop_all
  for a in $IP $CLI $RELAY; do ip addr del $a/32 dev lo 2>/dev/null; done
  [ "$DDNS_CREATED" = 1 ] && rm -f /etc/bind/ddi-ddns.key
  [ "$RNDC_CREATED" = 1 ] && rm -f /etc/bind/rndc.key
  rm -rf "$W" "$T_TMP" /run/kea/kea4-ctrl-socket*
}
trap cleanup EXIT
for a in $IP $CLI $RELAY; do ip addr add $a/32 dev lo 2>/dev/null; done
if [ ! -f /etc/bind/ddi-ddns.key ]; then mkdir -p /etc/bind; tsig-keygen -a hmac-sha256 ddi-ddns > /etc/bind/ddi-ddns.key; DDNS_CREATED=1; fi
if [ ! -f /etc/bind/rndc.key ]; then rndc-confgen -a -c /etc/bind/rndc.key >/dev/null 2>&1; RNDC_CREATED=1; fi
chgrp bind /etc/bind/ddi-ddns.key /etc/bind/rndc.key; chmod 640 /etc/bind/ddi-ddns.key /etc/bind/rndc.key
printf 'include "%s/named.conf.options";\ninclude "%s/named.conf.local";\n' "$W/bind" "$W/bind" > "$W/bind/named.conf"

# doublure de systemctl : agit sur les vrais processus et note chaque appel (« 9>&- » : sous systemd, un service n'hérite pas du verrou de ddibuntu-reload)
cat > "$W/bin/systemctl" <<SH
#!/bin/bash
echo "\$*" >> "$W/systemctl.log"
alive() { [ -f "$W/\$1.pid" ] && grep -qE '^State:[[:space:]]+[A-Y]' "/proc/\$(cat "$W/\$1.pid")/status" 2>/dev/null; }
start_named() { setsid named -u bind -g -c "$W/bind/named.conf" >>"$W/named.log" 2>&1 9>&- & echo \$! > "$W/named.pid"; for _ in \$(seq 50); do rndc status >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
start_kea() { rm -f /run/kea/kea4-ctrl-socket*; KEA_LOCKFILE_DIR=/run/lock/kea KEA_PIDFILE_DIR=/run/kea setsid kea-dhcp4 -c "$W/kea/kea-dhcp4.conf" >>"$W/kea.log" 2>&1 9>&- & echo \$! > "$W/kea.pid"; for _ in \$(seq 50); do [ -S /run/kea/kea4-ctrl-socket ] && return 0; sleep 0.1; done; return 1; }
stop() { alive "\$1" && { kill "\$(cat "$W/\$1.pid")"; for _ in \$(seq 50); do alive "\$1" || break; sleep 0.1; done; }; rm -f "$W/\$1.pid"; }
[ ! -f "$W/kea-refuse" ] || case "\$*" in *kea*) case "\$1" in reload-or-restart) kill -9 "\$(cat "$W/kea.pid" 2>/dev/null)" 2>/dev/null; rm -f "$W/kea.pid"; exit 1 ;; esac ;; esac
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

SERIAL=100
opts() {
  cat > "$W/gen/named.conf.options" <<CONF
// Généré par Ipnoria — ne pas modifier à la main.
include "/etc/bind/ddi-ddns.key";
options {
  directory "/var/cache/bind";
  listen-on { $IP; };
  listen-on-v6 { none; };
  recursion yes;
  allow-recursion { 127.0.0.0/8; };
  allow-query { any; };
  allow-transfer { none; };
  dnssec-validation no;
  check-names primary warn;
  querylog no;
  response-policy { zone "rpz.ddibuntu.local" policy given; } min-update-interval 1 qname-wait-recurse no;
};
CONF
}
zones_conf() {   # zones_conf [vue]
  local s='zone "sta.test" { type primary; file "'"$W/zones/db.${1:+$1.}"'sta.test"; notify yes; };
zone "dyn.test" { type primary; file "'"$W/zones/db.${1:+$1.}"'dyn.test"; notify yes; allow-update { key "ddi-ddns"; }; };
zone "rpz.ddibuntu.local" { type primary; file "'"$W/zones/db.rpz${1:+-$1}"'"; allow-query { none; }; };'
  { echo '// Généré par Ipnoria — ne pas modifier à la main.'; if [ -n "${1:-}" ]; then printf 'view "%s" {\n  match-clients { any; };\n  recursion yes;\n%s\n};\n' "$1" "$s"; else printf '%s\n' "$s"; fi; } > "$W/gen/named.conf.zones"
}
zone() {   # zone FICHIER NOM "enregistrements" : nouvelle série à chaque écriture, comme la console
  SERIAL=$((SERIAL + 1))
  printf '$ORIGIN %s.\n$TTL 300\n@ IN SOA ns1.%s. hostmaster.%s. ( %s 3600 600 86400 300 )\n@ IN NS ns1.%s.\nns1 IN A %s\n%s' "$2" "$2" "$2" "$SERIAL" "$2" "$IP" "${3:+$3$'\n'}" > "$W/gen/zones/$1"
}
rpz() { SERIAL=$((SERIAL + 1)); { printf '$ORIGIN rpz.ddibuntu.local.\n$TTL 300\n@ IN SOA localhost. root.localhost. ( %s 3600 600 86400 300 )\n@ IN NS localhost.\n' "$SERIAL"; for d in "$@"; do printf '%s IN CNAME .\n*.%s IN CNAME .\n' "$d" "$d"; done; } > "$W/gen/zones/db.rpz"; }
kea() {   # kea "mac ip" ... [durée=N]
  python3 - "$W/gen/kea-dhcp4.conf" "$IP" "$RELAY" "$@" <<'PY'
import json, sys
out, ip, relay, *rest = sys.argv[1:]
life = next((int(x[6:]) for x in rest if x.startswith("durée=")), 3600)
res = [dict(zip(("hw-address", "ip-address"), x.split())) for x in rest if not x.startswith("durée=")]
json.dump({"Dhcp4": {"interfaces-config": {"interfaces": ["lo/" + ip], "dhcp-socket-type": "udp"}, "control-socket": {"socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket"},
  "lease-database": {"type": "memfile", "persist": False}, "valid-lifetime": life, "subnet4": [{"id": 1, "subnet": "10.30.0.0/24", "pools": [{"pool": "10.30.0.100 - 10.30.0.200"}],
  "relay": {"ip-addresses": [relay]}, "reservations": res}], "loggers": [{"name": "kea-dhcp4", "output_options": [{"output": "stdout"}], "severity": "INFO"}]}}, open(out, "w"), indent=2)
PY
}
N=1000
rl() {
  N=$((N + 1)); echo "$N" > "$W/gen/.deployed"; : > "$W/systemctl.log"
  env PATH="$W/bin:$PATH" DDI_GENERATED_DIR="$W/gen" DDI_BIND_ETC="$W/bind" DDI_ZONES_RUNTIME_DIR="$W/zones" DDI_KEA_ETC="$W/kea" DDI_STATE_DIR="$W/state" DDI_CLUSTER_DIR="$W/aucun" DDI_AD_DIR="$W/aucun" \
    DDI_LOCK_FILE="$W/reload.lock" bash "$RELOAD" "$@" > "$W/rl.log" 2>&1
}
q() { dig +short +tries=1 +time=3 @$IP "$@" 2>&1; }
served() { local i=0; while [ $i -lt 50 ]; do [ "$(q "$2" "$3")" = "$4" ] && { ok "$1"; return; }; sleep 0.1; i=$((i + 1)); done; ko "$1" "attendu [$4], obtenu [$(q "$2" "$3")]"; }
blocked() { local i=0; while [ $i -lt 50 ]; do dig +tries=1 +time=3 @$IP "$2" A | grep -q 'status: NXDOMAIN' && dig +tries=1 +time=3 @$IP "$2" A | grep -q 'rpz.ddibuntu.local' && { ok "$1"; return; }; sleep 0.1; i=$((i + 1)); done; ko "$1" "$(dig +tries=1 +time=3 @$IP "$2" A | head -8 | tr '\n' ' ')"; }
upd() { printf 'server %s\nzone dyn.test\nupdate %s\nsend\n' "$IP" "$1" | nsupdate -k /etc/bind/ddi-ddns.key 2>&1; }
dhcp() { python3 "$ROOT/tests/relay_client.py" $RELAY "$1" $IP | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ack") or "")'; }
soa() { q "$1" SOA | awk '{print $3}'; }
pid() { cat "$W/$1.pid" 2>/dev/null; }
calls() { grep -vE '^(is-active|enable)' "$W/systemctl.log" | sort | tr '\n' ',' ; }

echo "== Premier déploiement =="
opts; zones_conf; zone db.sta.test sta.test; zone db.dyn.test dyn.test; rpz pub.example; kea
check "ddibuntu-reload" rl
served "zone statique servie" ns1.sta.test A "$IP"; served "zone dynamique servie" ns1.dyn.test A "$IP"; blocked "filtrage actif" pub.example
expect_grep "le résultat cite la demande appliquée" "^marker=$N\$" "$W/state/reload-status"
KP="$(pid kea)"; NP="$(pid named)"
check "Kea et BIND lancés" test -n "$KP" -a -n "$NP"

echo "== Rien n'a changé =="
check "second passage" rl
expect_eq "aucun service relu" "" "$(calls)"

echo "== Règle de filtrage : BIND seul =="
rpz pub.example nouveau.example; check "ddibuntu-reload" rl
blocked "le nouveau domaine est bloqué" nouveau.example; blocked "l'ancien l'est toujours" pub.example
expect_eq "Kea n'est ni relu ni redémarré" "reload named," "$(calls)"; expect_eq "même processus Kea" "$KP" "$(pid kea)"

echo "== Réservation : Kea seul, sans arrêt =="
B="$(dhcp 02:00:00:00:05:01)"; check "avant : une adresse de la plage" test -n "$B" -a "$B" != 10.30.0.20
kea "02:00:00:00:05:02 10.30.0.20"; check "ddibuntu-reload" rl
expect_eq "aucun service arrêté ni BIND relu" "" "$(calls)"; expect_eq "même processus Kea" "$KP" "$(pid kea)"; expect_grep "relu par la prise de contrôle" 'réservations relues sans arrêt' "$W/rl.log"
expect_eq "la réservation est servie (échange DHCP réel)" 10.30.0.20 "$(dhcp 02:00:00:00:05:02)"
kea "02:00:00:00:05:02 10.30.0.21"; check "réservation modifiée" rl; expect_eq "…nouvelle adresse servie" 10.30.0.21 "$(dhcp 02:00:00:00:05:02)"
kea; check "réservation retirée" rl; check "…le poste reprend une adresse de la plage" test "$(dhcp 02:00:00:00:05:02 | cut -d. -f4)" -ge 100
kea durée=7200; check "autre réglage de Kea" rl; expect_eq "…redémarrage, comme avant" "reload-or-restart kea-dhcp4-server," "$(calls)"

echo "== Zone statique =="
zone db.sta.test sta.test 'www IN A 10.30.0.50'; check "ddibuntu-reload" rl; served "nom publié" www.sta.test A 10.30.0.50

echo "== Zone dynamique : l'écart est publié, les noms reçus restent =="
upd 'add bail1.dyn.test 300 A 10.30.0.151' >/dev/null; upd 'add bail2.dyn.test 300 A 10.30.0.152' >/dev/null; S0="$(soa dyn.test)"
zone db.dyn.test dyn.test 'poste IN A 10.30.0.60'; check "ddibuntu-reload" rl
served "nom ajouté dans la console servi tout de suite" poste.dyn.test A 10.30.0.60
served "nom reçu par mise à jour conservé" bail1.dyn.test A 10.30.0.151
check "numéro de série croissant ($S0 → $(soa dyn.test))" test "$(soa dyn.test)" -gt "$S0"
check "la zone accepte de nouveau les mises à jour" bash -c "printf 'server $IP\nzone dyn.test\nupdate add bail3.dyn.test 300 A 10.30.0.153\nsend\n' | nsupdate -k /etc/bind/ddi-ddns.key"
served "…et les sert" bail3.dyn.test A 10.30.0.153
PATH="$W/bin:$PATH" systemctl restart named; NP="$(pid named)"
served "après un redémarrage de BIND : nom de la console" poste.dyn.test A 10.30.0.60; served "après un redémarrage de BIND : noms reçus" bail1.dyn.test A 10.30.0.151; served "…y compris le dernier" bail3.dyn.test A 10.30.0.153
rpz pub.example; check "autre modification sans rapport" rl; served "les noms reçus sont toujours là" bail2.dyn.test A 10.30.0.152
zone db.dyn.test dyn.test 'poste2 IN A 10.30.0.61'; check "nom retiré et nom ajouté" rl
served "nom retiré de la console" poste.dyn.test A ""; served "nom ajouté" poste2.dyn.test A 10.30.0.61; served "nom reçu intact" bail1.dyn.test A 10.30.0.151

# première application après la mise à jour vers la 0.28.0 : aucune référence encore, et un nom resté en attente depuis un ancien déploiement
rm -rf "$W/state/applied-zones"; zone db.dyn.test dyn.test $'poste2 IN A 10.30.0.61\nattente IN A 10.30.0.62'; check "sans référence du dernier fichier appliqué" rl
served "nom en attente publié" attente.dyn.test A 10.30.0.62; served "noms reçus conservés" bail1.dyn.test A 10.30.0.151
zone db.dyn.test dyn.test 'poste2 IN A 10.30.0.61'; check "application suivante" rl; served "nom retiré" attente.dyn.test A ""

echo "== Refus : rien ne change =="
S1="$(soa dyn.test)"
zone db.dyn.test dyn.test $'poste2 IN A 10.30.0.61\nbail1 IN CNAME poste2'
check_fail "alias en conflit avec un nom reçu : refusé" rl
expect_grep "le résultat dit pourquoi" '^message=zone dynamique dyn.test : publication refusée' "$W/state/reload-status"; expect_grep "…et pour quelle demande" "^marker=$N\$" "$W/state/reload-status"
served "nom reçu toujours servi" bail1.dyn.test A 10.30.0.151; expect_eq "zone inchangée" "$S1" "$(soa dyn.test)"
check "la zone n'est pas restée figée" bash -c "printf 'server $IP\nzone dyn.test\nupdate add bail4.dyn.test 300 A 10.30.0.154\nsend\n' | nsupdate -k /etc/bind/ddi-ddns.key"
# Kea refuse de repartir APRÈS la publication des zones : tout revient en arrière, zones comprises
zone db.dyn.test dyn.test $'poste2 IN A 10.30.0.61\nposte3 IN A 10.30.0.63'; zone db.sta.test sta.test 'www IN A 10.30.0.51'; kea durée=1800; touch "$W/kea-refuse"
check_fail "Kea refuse : application annulée" rl; rm -f "$W/kea-refuse"
served "zone statique revenue" www.sta.test A 10.30.0.50; served "zone dynamique : ajout retiré" poste3.dyn.test A ""; served "zone dynamique : nom reçu gardé" bail4.dyn.test A 10.30.0.154
touch "$W/kea-refuse"; kea durée=7200; zone db.dyn.test dyn.test 'poste2 IN A 10.30.0.61'; zone db.sta.test sta.test 'www IN A 10.30.0.52'
check "Kea arrêté AVANT, sans rapport avec la modification : le DNS s'applique quand même" rl; served "nom publié" www.sta.test A 10.30.0.52
expect_grep "…et le résultat signale le service arrêté" '^message=configuration appliquée ; attention, le service DHCP est arrêté' "$W/state/reload-status"
rm -f "$W/kea-refuse"; check "retour à la normale" rl; check "Kea relancé par l'application suivante" test -n "$(pid kea)"

echo "== Deux dépôts rapprochés : le second, déposé pendant le premier, est appliqué aussi =="
cat > "$W/bin/named-checkconf" <<SH
#!/bin/bash
if [ -f "$W/pendant" ]; then rm -f "$W/pendant"; cp "$W/rpz.suivant" "$W/gen/zones/db.rpz"; echo 9999 > "$W/gen/.deployed"; fi
exec $(command -v named-checkconf) "\$@"
SH
chmod +x "$W/bin/named-checkconf"
rpz pub.example second.example; mv "$W/gen/zones/db.rpz" "$W/rpz.suivant"; rpz pub.example premier.example; touch "$W/pendant"
check "un seul lancement" rl; rm -f "$W/bin/named-checkconf"
blocked "le dernier dépôt est appliqué" second.example; expect_grep "…et c'est lui que le résultat cite" '^marker=9999$' "$W/state/reload-status"

echo "== Vues =="
for f in dyn sta; do cp "$W/gen/zones/db.$f.test" "$W/gen/zones/db.interne.$f.test"; rm "$W/gen/zones/db.$f.test"; done; mv "$W/gen/zones/db.rpz" "$W/gen/zones/db.rpz-interne"
zones_conf interne; check "passage à une vue" rl; served "zone servie dans la vue" poste2.dyn.test A 10.30.0.61
upd 'add bail5.dyn.test 300 A 10.30.0.155' >/dev/null
zone db.interne.dyn.test dyn.test $'poste2 IN A 10.30.0.61\nposte4 IN A 10.30.0.64'; check "ajout dans la vue" rl
served "nom ajouté" poste4.dyn.test A 10.30.0.64; served "nom reçu conservé" bail5.dyn.test A 10.30.0.155

echo "== BIND arrêté : la zone est tenue à jour sur le disque, journal compris =="
upd 'add bail6.dyn.test 300 A 10.30.0.156' >/dev/null
kill -9 "$(pid named)"; sleep 0.5       # arrêt brutal : bail6 n'est que dans le journal
zone db.interne.dyn.test dyn.test $'poste2 IN A 10.30.0.61\nposte4 IN A 10.30.0.64\nposte5 IN A 10.30.0.65'; check "ddibuntu-reload relance BIND" rl
served "nom ajouté" poste5.dyn.test A 10.30.0.65; served "nom du journal conservé" bail6.dyn.test A 10.30.0.156

note "non couvert : unité .path de systemd (doublure), mises à jour signées Kerberos, bascule du cluster pendant une application"
finish
