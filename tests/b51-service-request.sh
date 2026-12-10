#!/usr/bin/env bash
# Batterie 51 — redémarrage d'un service depuis la console : liste fermée, jamais un service actif, résultat publié sous forme de code.
# systemctl est remplacé par un bouchon : on vérifie la logique de ddibuntu-service (validation, choix de l'unité, résultat), pas systemd.
set -u
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

SVC="$RFS/usr/local/sbin/ddibuntu-service"
mkdir -p "$T_TMP/bin" "$T_TMP/gen" "$T_TMP/run" "$T_TMP/st"
cat > "$T_TMP/bin/systemctl" <<'FAKE'
#!/bin/bash
# état : un fichier par unité (active|inactive|failed) ; « .enabled » et « .broken » en option ; journal des appels dans calls.log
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
chmod +x "$T_TMP/bin/systemctl"
export FAKE_ST="$T_TMP/st" DDI_SYSTEMCTL="$T_TMP/bin/systemctl" DDI_LIBDIR="$RFS/usr/local/lib/ddibuntu"
export DDI_GENERATED_DIR="$T_TMP/gen" DDI_RUN_DIR="$T_TMP/run" DDI_SERVICE_WAIT=1

req() { rm -f "$T_TMP/st/calls.log"; printf '%s' "$1" > "$T_TMP/gen/.service-request"; "$SVC" request >/dev/null 2>&1 || true; }
res() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$T_TMP/run/service-result.json" "$1"; }
count() { local n; n="$(grep -c -- "$1" "$T_TMP/st/calls.log" 2>/dev/null)"; echo "${n:-0}"; }   # appels du bouchon correspondant au motif ; 0 si aucun appel
restarted() { count '^restart'; }
unit() { printf '%s' "$2" > "$T_TMP/st/$1"; }

echo "== Heure : redémarrage d'un service arrêté =="
unit chrony.service inactive; : > "$T_TMP/st/chrony.service.enabled"
req '{"action":"restart","name":"time"}'
expect_eq "demande consommée" no "$([ -e "$T_TMP/gen/.service-request" ] && echo yes || echo no)"
expect_eq "résultat : ok" True "$(res ok)"
expect_eq "résultat : code restarted" restarted "$(res code)"
expect_eq "résultat : nom du service" time "$(res name)"
expect_eq "chrony est actif" active "$(cat "$T_TMP/st/chrony.service")"
expect_grep "photographie de santé relancée aussitôt" 'start --no-block ddibuntu-health.service' "$T_TMP/st/calls.log"

echo "== Un service actif n'est jamais redémarré =="
req '{"action":"restart","name":"time"}'
expect_eq "déjà actif : refusé" False "$(res ok)"
expect_eq "déjà actif : code already_active" already_active "$(res code)"
expect_eq "déjà actif : aucun redémarrage" 0 "$(restarted)"

echo "== Liste fermée =="
for n in named dns ddibuntu-console postgresql 'time; reboot' '../x' ''; do
  req "{\"action\":\"restart\",\"name\":\"$n\"}"
  expect_eq "nom refusé [$n] : code invalid" invalid "$(res code)"
  expect_eq "nom refusé [$n] : aucun redémarrage" 0 "$(restarted)"
done
req '{"action":"stop","name":"time"}'
expect_eq "autre action refusée" invalid "$(res code)"
req 'pas du json'
expect_eq "demande illisible refusée" invalid "$(res code)"
req '{"action":"restart","name":"time","unit":"ddibuntu-console.service"}'
expect_eq "l'unité ne vient jamais de la demande (aucun appel sur la console)" 0 "$(count 'ddibuntu-console')"
rm -f "$T_TMP/gen/.service-request"; printf '{"action":"restart","name":"keepalived"}' > "$T_TMP/other"; ln -s "$T_TMP/other" "$T_TMP/gen/.service-request"
rm -f "$T_TMP/st/calls.log"; "$SVC" request >/dev/null 2>&1 || true
expect_eq "lien symbolique : demande consommée mais ignorée" invalid "$(res code)"
expect_eq "lien symbolique : aucun redémarrage" 0 "$(restarted)"

echo "== Adresse de service =="
unit keepalived.service failed
req '{"action":"restart","name":"keepalived"}'
expect_eq "keepalived en échec : redémarré" restarted "$(res code)"
expect_eq "keepalived actif" active "$(cat "$T_TMP/st/keepalived.service")"

echo "== Échecs =="
unit keepalived.service failed; : > "$T_TMP/st/keepalived.service.broken"
req '{"action":"restart","name":"keepalived"}'
expect_eq "redémarrage impossible : ok=False" False "$(res ok)"
expect_eq "redémarrage impossible : code failed" failed "$(res code)"
rm -f "$T_TMP/st/chrony.service" "$T_TMP/st/chrony.service.enabled" "$T_TMP/st/systemd-timesyncd.service"
req '{"action":"restart","name":"time"}'
expect_eq "aucun service d'heure : code absent" absent "$(res code)"

echo "== Repli sur systemd-timesyncd =="
unit systemd-timesyncd.service inactive; : > "$T_TMP/st/systemd-timesyncd.service.enabled"
req '{"action":"restart","name":"time"}'
expect_eq "timesyncd redémarré à défaut de chrony" restarted "$(res code)"
expect_eq "timesyncd actif" active "$(cat "$T_TMP/st/systemd-timesyncd.service")"

finish
