#!/usr/bin/env bash
# Batterie 52 — relance automatique des services (ddibuntu-service watchdog) : délai de trois contrôles, liste fermée, limites par heure,
# interrupteur, journal des actions avec la cause. systemctl et journalctl sont des bouchons : on vérifie la logique, pas systemd.
set -u
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

SVC="$RFS/usr/local/sbin/ddibuntu-service"
mkdir -p "$T_TMP/bin" "$T_TMP/gen" "$T_TMP/run" "$T_TMP/st" "$T_TMP/etc"
cat > "$T_TMP/bin/systemctl" <<'FAKE'
#!/bin/bash
st="$FAKE_ST"; echo "$*" >> "$st/calls.log"
u="${*: -1}"
case "$1" in
  show)       [ -f "$st/$u" ] && echo loaded || echo not-found ;;
  is-active)  s="$(cat "$st/$u" 2>/dev/null || echo inactive)"; echo "$s"; [ "$s" = active ] ;;
  is-enabled) if [ -f "$st/$u.enabled" ]; then echo enabled; else echo disabled; exit 1; fi ;;
  restart)    [ -f "$st/$u.broken" ] && exit 1; echo active > "$st/$u" ;;
  start)      exit 0 ;;
esac
FAKE
cat > "$T_TMP/bin/journalctl" <<'FAKE'
#!/bin/bash
printf 'ligne 1\nchronyd: Could not open /etc/chrony/chrony.conf\n\033[31mligne 3 colorée\033[0m\n'
FAKE
chmod +x "$T_TMP/bin/systemctl" "$T_TMP/bin/journalctl"
export FAKE_ST="$T_TMP/st" DDI_SYSTEMCTL="$T_TMP/bin/systemctl" DDI_JOURNALCTL="$T_TMP/bin/journalctl" DDI_LIBDIR="$RFS/usr/local/lib/ddibuntu"
export DDI_GENERATED_DIR="$T_TMP/gen" DDI_RUN_DIR="$T_TMP/run" DDI_SERVICE_WAIT=1 DDI_SERVICE_WATCHDOG_CONF="$T_TMP/etc/service-watchdog.conf"
export DDI_WATCHDOG_SPACING=0

count() { local n; n="$(grep -c -- "$1" "$T_TMP/st/calls.log" 2>/dev/null)"; echo "${n:-0}"; }
unit() { printf '%s' "$2" > "$T_TMP/st/$1"; }
tick() { "$SVC" watchdog >/dev/null 2>&1 || true; }
ev() { python3 -c 'import json,sys; e=json.load(open(sys.argv[1])); print(len(e) if sys.argv[2]=="n" else e[-1][sys.argv[2]])' "$T_TMP/run/service-events.json" "$1" 2>/dev/null || echo none; }
reset() { rm -rf "$T_TMP/st" "$T_TMP/run"; mkdir -p "$T_TMP/st" "$T_TMP/run"; rm -f "$T_TMP/etc/service-watchdog.conf"; }

echo "== Trois contrôles de suite avant la première relance =="
reset; unit named.service failed; : > "$T_TMP/st/named.service.enabled"
tick; tick
expect_eq "après 2 contrôles : pas de relance" 0 "$(count '^restart')"
tick
expect_eq "au 3e contrôle : relancé" 1 "$(count '^restart -- named.service')"
expect_eq "named est actif" active "$(cat "$T_TMP/st/named.service")"
expect_eq "journal : source auto" auto "$(ev source)"
expect_eq "journal : nom dns" dns "$(ev name)"
expect_eq "journal : code restarted" restarted "$(ev code)"

echo "== Un service qui repart seul remet le compteur à zéro =="
reset; unit kea-dhcp4-server.service failed; : > "$T_TMP/st/kea-dhcp4-server.service.enabled"
tick; tick; unit kea-dhcp4-server.service active; tick; unit kea-dhcp4-server.service failed; tick; tick
expect_eq "compteur remis à zéro : pas de relance" 0 "$(count '^restart')"

echo "== États transitoires, services non attendus, services hors liste =="
reset; unit named.service activating; : > "$T_TMP/st/named.service.enabled"
for _ in 1 2 3 4; do tick; done
expect_eq "activating : jamais relancé" 0 "$(count '^restart')"
reset; unit named.service failed          # non activé : pas attendu sur ce nœud
for _ in 1 2 3 4; do tick; done
expect_eq "service non activé : jamais relancé" 0 "$(count '^restart')"
reset; for u in nftables.service samba-ad-dc.service ddibuntu-console.service postgresql.service etcd.service patroni.service; do unit "$u" failed; : > "$T_TMP/st/$u.enabled"; done
for _ in 1 2 3 4 5; do tick; done
expect_eq "services hors liste : jamais relancés" 0 "$(count '^restart')"

echo "== Heure : chrony ou timesyncd =="
reset; unit chrony.service inactive; : > "$T_TMP/st/chrony.service.enabled"
for _ in 1 2 3; do tick; done
expect_eq "chrony relancé" 1 "$(count '^restart -- chrony.service')"

echo "== Au plus trois relances par heure, puis la veille n'insiste plus =="
reset; unit named.service failed; : > "$T_TMP/st/named.service.enabled"; : > "$T_TMP/st/named.service.broken"
for _ in $(seq 1 12); do tick; done
expect_eq "3 tentatives au plus" 3 "$(count '^restart -- named.service')"
expect_eq "journal : échecs consignés" failed "$(ev code)"
expect_eq "journal : cause (journal de l'unité) conservée" 3 "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))[-1]["detail"]))' "$T_TMP/run/service-events.json")"
expect_eq "journal : séquences de contrôle retirées" no "$(grep -q $'\033' "$T_TMP/run/service-events.json" && echo yes || echo no)"

echo "== Espacement entre deux relances =="
reset; unit named.service failed; : > "$T_TMP/st/named.service.enabled"; : > "$T_TMP/st/named.service.broken"
DDI_WATCHDOG_SPACING=300 bash -c 'for _ in 1 2 3 4 5 6; do "$0" watchdog >/dev/null 2>&1 || true; done' "$SVC"
expect_eq "espacées de 5 minutes : une seule tentative" 1 "$(count '^restart -- named.service')"

echo "== Interrupteur =="
reset; unit named.service failed; : > "$T_TMP/st/named.service.enabled"
printf '%s' '{"action":"auto","enabled":false}' > "$T_TMP/gen/.service-request"; "$SVC" request >/dev/null 2>&1 || true
expect_grep "fichier de configuration : off" 'AUTO_RESTART="off"' "$T_TMP/etc/service-watchdog.conf"
expect_eq "résultat : saved" saved "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["code"])' "$T_TMP/run/service-result.json")"
for _ in 1 2 3 4; do tick; done
expect_eq "coupée : aucune relance" 0 "$(count '^restart')"
printf '%s' '{"action":"auto","enabled":true}' > "$T_TMP/gen/.service-request"; "$SVC" request >/dev/null 2>&1 || true
expect_grep "fichier de configuration : on" 'AUTO_RESTART="on"' "$T_TMP/etc/service-watchdog.conf"
for _ in 1 2 3; do tick; done
expect_eq "réactivée : relance au 3e contrôle" 1 "$(count '^restart -- named.service')"
printf '%s' '{"action":"auto","enabled":"oui"}' > "$T_TMP/gen/.service-request"; "$SVC" request >/dev/null 2>&1 || true
expect_eq "valeur non booléenne refusée" invalid "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["code"])' "$T_TMP/run/service-result.json")"

echo "== Redémarrage manuel : consigné avec la cause =="
reset; unit chrony.service failed; : > "$T_TMP/st/chrony.service.enabled"; : > "$T_TMP/st/chrony.service.broken"
printf '%s' '{"action":"restart","name":"time"}' > "$T_TMP/gen/.service-request"; "$SVC" request >/dev/null 2>&1 || true
expect_eq "journal : source manual" manual "$(ev source)"
expect_eq "journal : code failed" failed "$(ev code)"
expect_eq "journal : cause visible" 1 "$(grep -c 'Could not open' "$T_TMP/run/service-events.json")"
reset; unit named.service failed; : > "$T_TMP/st/named.service.enabled"
printf '%s' '{"action":"restart","name":"dns"}' > "$T_TMP/gen/.service-request"; "$SVC" request >/dev/null 2>&1 || true
expect_eq "dns redémarrable à la demande" restarted "$(ev code)"

echo "== Auto-réparation de l'unité des demandes (mise à jour par l'ancien script) =="
reset; unit ddibuntu-service-request.path inactive
tick
expect_eq "unité réactivée : activée" 1 "$(count 'enable -- ddibuntu-service-request.path')"
expect_eq "unité réactivée : démarrée" 1 "$(count 'start -- ddibuntu-service-request.path')"
expect_eq "journal : unit-repaired consigné" unit-repaired "$(ev code)"
reset; unit ddibuntu-service-request.path active; : > "$T_TMP/st/ddibuntu-service-request.path.enabled"
tick
expect_eq "unité saine : rien à faire" 0 "$(count 'enable -- ddibuntu-service-request.path')"
reset
expect_eq "unité absente (autre version) : rien à faire" 0 "$(count 'enable -- ddibuntu-service-request.path')"

finish
