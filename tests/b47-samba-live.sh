#!/usr/bin/env bash
# b47-samba-live.sh — contrôleur de domaine Samba AD hébergé (B2.0) sur un VRAI Samba : validation de chaque dépôt de la console (domaine,
# NetBIOS, contrôleur, adresse, réseaux, mot de passe, liens symboliques, champs inattendus), garde du BIND d'Ipnoria (l'adresse doit être
# exclue de « listen-on » avant tout démarrage), refus hors des réseaux de l'interface et sur l'arbitre, provisionnement réel au niveau 2016
# (schéma 88, sept rôles), LDAPS et Kerberos sur la SEULE adresse du contrôleur, liaison avec le mot de passe déposé, aucun mot de passe
# dans les fichiers, l'état ou les résultats, réseaux clients, arrêt (adresse retirée, pare-feu refermé), redémarrage, désinstallation
# confirmée par le nom du domaine (mise de côté 0700), règles du pare-feu (nft -c).
# Prérequis : root, samba + samba-ad-provision + python3-samba, ldap-utils, une interface « dummy » (module noyau) ; ignorée sinon.
# Le service est lancé par une doublure de systemctl (pas de systemd dans le banc) qui joue ExecStartPre / ExecStart / ExecStopPost.
set -u
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

SMB_CMD="$RFS/usr/local/sbin/ddibuntu-samba"
HELPER="$RFS/usr/local/lib/ddibuntu/samba-helper.py"
skip() { echo "SKIP: $*"; printf 'RESULT %s pass=0 fail=0 (ignorée)\n' "$T_NAME"; exit 0; }
[[ "$(id -u)" -eq 0 ]] || skip "root requis"
for b in /usr/sbin/samba samba-tool ldapsearch ip; do command -v "$b" >/dev/null || skip "$b absent"; done
[[ -d /usr/share/samba/setup ]] || skip "paquet samba-ad-provision absent"
PY=""; for p in /usr/bin/python3.12 /usr/bin/python3; do [[ -x "$p" ]] && "$p" -c 'import ldb, samba' 2>/dev/null && { PY="$p"; break; }; done
[[ -n "$PY" ]] || skip "aucun Python avec les modules de Samba"

# interface « dummy » si le noyau la permet ; sinon le réseau 10.77.5.0/24 est posé sur lo (le banc ne touche jamais une vraie interface)
IF=ddisb0; MAIN=10.77.5.1; ADDR=10.77.5.50; OWN_IF=1
ip link del "$IF" >/dev/null 2>&1 || true
if ip link add "$IF" type dummy 2>/dev/null; then ip link set "$IF" up; else IF=lo; OWN_IF=0; ip addr del "$MAIN/24" dev lo >/dev/null 2>&1; fi
ip addr add "$MAIN/24" dev "$IF" || skip "adresse de test impossible à poser"

T="$T_TMP"; mkdir -p "$T/gen" "$T/run" "$T/state" "$T/srun" "$T/log" "$T/bin"
export DDI_LIBDIR="$RFS/usr/local/lib/ddibuntu" DDI_GENERATED_DIR="$T/gen" DDI_RUN_DIR="$T/run" DDI_STATE_DIR="$T/state" DDI_SAMBA_RUNDIR="$T/srun" \
  DDI_SAMBA_LOGDIR="$T/log" DDI_SAMBA_SYSTEMCTL="$T/bin/systemctl" DDI_FW_BIN="$T/bin/fw" DDI_SAMBA_BIND_OPTS="$T/named.conf.options" DDI_SAMBA_IFACE="$IF" \
  DDI_CLUSTER_CONF="$T/cluster.conf" DDI_CLUSTER_CMD="$T/bin/cluster" DDI_SAMBA_LOCK="$T/lock" DDI_ARPING=/nonexistent DDI_SAMBA_PYTHON="$PY" \
  DDI_CONF_FILE="$T/ddibuntu.conf" DDI_SAMBA_READY_WAIT=90 DDI_SAMBA_HELPER_ROOTS="$T" DDI_CHRONYD=/nonexistent DDI_CHRONY_CONFD="$T/chrony" SMB_CMD
SDIR="$T/state/samba"; CONF="$SDIR/etc/smb.conf"

# doublure de systemctl : ExecStartPre (net-up), samba en démon, ExecStopPost (net-down). Le démon ne doit pas hériter du verrou de
# ddibuntu-samba (descripteur 9) : sous systemd il ne l'hérite pas, et ici toutes les demandes suivantes attendraient le verrou.
cat > "$T/bin/systemctl" <<'EOF'
#!/bin/bash
S="$DDI_STATE_DIR/fake-systemd"; mkdir -p "$S"; act="$1"; [[ "${2:-}" = --quiet ]] && shift; [[ "${2:-}" = --now ]] && { now=1; shift; } || now=0
pid() { cat "$DDI_SAMBA_RUNDIR/samba.pid" 2>/dev/null; }
alive() { local p; p="$(pid)"; [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; }
stop() { local p; p="$(pid)"; if [[ -n "$p" ]]; then kill "$p" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$p" 2>/dev/null || break; sleep 0.3; done; fi; rm -f "$DDI_SAMBA_RUNDIR/samba.pid"; "$SMB_CMD" net-down; }
echo "$*" >> "$S/calls"
case "$act" in
  enable) touch "$S/enabled" ;;
  disable) rm -f "$S/enabled"; [[ "$now" = 1 ]] && stop ;;
  restart) stop; "$SMB_CMD" net-up || exit 1; ( KRB5_CONFIG="$DDI_STATE_DIR/samba/etc/krb5.conf" RESOLV_CONF="$DDI_STATE_DIR/samba/etc/resolv.conf" setsid nohup /usr/sbin/samba -s "$DDI_STATE_DIR/samba/etc/smb.conf" -D </dev/null >/dev/null 2>&1 9>&- & ); for _ in $(seq 1 40); do alive && exit 0; sleep 0.25; done; exit 1 ;;
  is-active) alive ;;
  is-enabled) [[ -f "$S/enabled" ]] ;;
esac
EOF
printf '#!/bin/bash\necho "fw $*" >> "%s/fw.log"\n' "$T" > "$T/bin/fw"
printf '#!/bin/bash\ncat "%s/role" 2>/dev/null\n' "$T" > "$T/bin/cluster"
chmod +x "$T/bin/"*
cleanup() { "$T/bin/systemctl" disable --now ddibuntu-samba.service >/dev/null 2>&1; if [[ "$OWN_IF" = 1 ]]; then ip link del "$IF" >/dev/null 2>&1; else ip addr del "$MAIN/24" dev lo >/dev/null 2>&1; ip addr del "$ADDR/32" dev lo >/dev/null 2>&1; fi; rm -rf "$T_TMP"; }
trap cleanup EXIT

PW='Lab-Ctrl-Passw0rd-7!'
deposit() {   # $1 = JSON de provision.json (ou vide), $2 = mot de passe (ou vide)
  rm -rf "$T/gen/samba-in"; mkdir -p "$T/gen/samba-in"
  [[ -n "$1" ]] && printf '%s' "$1" > "$T/gen/samba-in/provision.json"
  [[ -n "${2:-}" ]] && printf '%s' "$2" > "$T/gen/samba-in/admin.pw"
  return 0
}
GOOD='{"realm":"corp.example.test","netbios":"CORP","dc":"dc1","address":"10.77.5.50","nets":["10.77.5.0/24","10.20.0.0/16"],"level":"2016"}'
with() { python3 -c 'import json,sys; d=json.loads(sys.argv[1]); exec(sys.argv[2]); print(json.dumps(d))' "$GOOD" "$1"; }
request() { printf '%s' "$1" > "$T/gen/.samba-request"; "$SMB_CMD" request >/dev/null 2>&1; }
res() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(("ok" if d["ok"] else "ko") + " " + d["action"] + " " + d["message"])' "$T/run/samba-result.json"; }
st() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); v=d
for k in sys.argv[2].split("."): v = v.get(k) if isinstance(v, dict) else None
print(json.dumps(v) if not isinstance(v, str) else v)' "$T/run/samba-status.json" "$1"; }

echo "== validation (check, sans effet)"
deposit "$GOOD" "$PW"; check "dépôt valide accepté" "$SMB_CMD" check "$T/gen/samba-in"
expect_eq "domaine normalisé" '{"address": "10.77.5.50", "dc": "dc1", "level": "2016", "netbios": "CORP", "nets": ["10.77.5.0/24", "10.20.0.0/16"], "realm": "corp.example.test"}' "$("$SMB_CMD" check "$T/gen/samba-in" 2>/dev/null)"
for case in 'd["realm"]="corp"' 'd["realm"]="corp..test"' 'd["realm"]="corp.example.1"' 'd["realm"]="co_rp.test"' 'd["netbios"]="CORPORATIONLONGUE"' 'd["netbios"]="DOMAIN"' 'd["netbios"]="1CORP"' \
  'd["dc"]="corp"' 'd["dc"]="controleur-tres-long"' 'd["dc"]="DC 1"' 'd["address"]="127.0.0.1"' 'd["address"]="169.254.1.1"' 'd["address"]="224.0.0.5"' 'd["address"]="fe80::1"' \
  'd["address"]="10.77.5.50; rm -rf /"' 'd["nets"]=["0.0.0.0/0"]' 'd["nets"]=["10.0.0.0/4"]' 'd["nets"]=["2001:db8::/32"]' 'd["nets"]=[]' 'd["level"]="2008_R2"' 'd["extra"]=1' 'd["realm"]="corp.example.test\ninclude = /etc/shadow"'; do
  deposit "$(with "$case")" "$PW"; check_fail "refusé : $case" "$SMB_CMD" check "$T/gen/samba-in"
done
for pw in 'Court-1!' 'toutminuscule-sans-chiffre' 'Administrator-Passw0rd-1' 'Corp-Passw0rd-12345' "$(printf 'Lab-Ctrl-Pass\tw0rd-7')"; do
  deposit "$GOOD" "$pw"; check_fail "mot de passe refusé : $(printf '%q' "$pw")" "$SMB_CMD" check "$T/gen/samba-in"
done
deposit "" "$PW"; ln -s /etc/hostname "$T/gen/samba-in/provision.json"; check_fail "provision.json en lien symbolique refusé" "$SMB_CMD" check "$T/gen/samba-in"
deposit "$GOOD" ""; ln -s /etc/hostname "$T/gen/samba-in/admin.pw"; check_fail "admin.pw en lien symbolique refusé" "$SMB_CMD" check "$T/gen/samba-in"
deposit "$GOOD" "$PW"; head -c 20000 /dev/zero | tr '\0' ' ' >> "$T/gen/samba-in/provision.json"; check_fail "provision.json trop volumineux refusé" "$SMB_CMD" check "$T/gen/samba-in"

echo "== garde du BIND (listen-on)"
lx() { printf '%s\n' "$1" > "$T/lx.conf"; "$PY" -I "$HELPER" listen-excluded "$T/lx.conf" "$ADDR"; }
check_fail "« any » sans exclusion : écoutée" lx 'options { listen-on { any; }; };'
check "« !adresse; any; » : exclue" lx "options { listen-on { !$ADDR; any; }; };"
check "liste explicite sans elle : exclue" lx "options { listen-on { $MAIN; }; };"
check_fail "réseau qui la contient : écoutée" lx 'options { listen-on { 10.77.5.0/24; }; };'
check_fail "aucun « listen-on » : écoutée" lx 'options { directory "/var/cache/bind"; };'
check_fail "« listen-on-v6 » seul : écoutée" lx 'options { listen-on-v6 { any; }; };'
check_fail "exclusion en commentaire seulement : écoutée" lx "options { // listen-on { !$ADDR; any; };
  listen-on { any; }; };"
check_fail "fichier absent : écoutée" "$PY" -I "$HELPER" listen-excluded "$T/absent.conf" "$ADDR"
check_fail "lecture hors des dossiers autorisés refusée" "$PY" -I "$HELPER" check-provision /etc/hostname
check_fail "chemin relatif refusé" "$PY" -I "$HELPER" check-provision provision.json
mkdir -p "$T/esc"; ln -sfn /etc "$T/esc/lien"; check_fail "dossier parent en lien symbolique hors des dossiers autorisés refusé" "$PY" -I "$HELPER" check-provision "$T/esc/lien/hostname"

echo "== demandes de la console refusées"
request '{"action":"supprimer-tout"}'; expect_grep "action inconnue" '^ko invalide demande invalide' <(res)
request '{"action":"provision","x":1}'; expect_grep "champ en trop" '^ko invalide' <(res)
ln -sf /etc/hostname "$T/gen/.samba-request"; "$SMB_CMD" request >/dev/null 2>&1; expect_grep "demande en lien symbolique" '^ko invalide' <(res)
printf 'options { listen-on { any; }; };\n' > "$T/named.conf.options"
deposit "$GOOD" "$PW"; request '{"action":"provision"}'
expect_grep "provisionnement refusé tant que le BIND écoute l'adresse" "^ko provision .*déployez la configuration DNS" <(res)
check_fail "dépôt (mot de passe) effacé après un refus" test -e "$T/gen/samba-in"
check_fail "rien créé après un refus" test -e "$SDIR"
printf 'options {\n  listen-on { !%s; any; };\n};\n' "$ADDR" > "$T/named.conf.options"
deposit "$(with 'd["address"]="10.77.5.1"')" "$PW"; request '{"action":"provision"}'; expect_grep "adresse de l'appliance refusée" "^ko provision .*sa propre adresse" <(res)
deposit "$(with 'd["address"]="192.0.2.77"')" "$PW"; request '{"action":"provision"}'; expect_grep "adresse hors des réseaux de l'interface refusée" "^ko provision .*n'est pas dans un réseau" <(res)
: > "$T/cluster.conf"; echo witness > "$T/role"
deposit "$GOOD" "$PW"; request '{"action":"provision"}'; expect_grep "refusé sur l'arbitre" "^ko provision .*arbitre" <(res)
echo "" > "$T/role"; deposit "$GOOD" "$PW"; request '{"action":"provision"}'; expect_grep "refusé si le rôle est inconnu" "^ko provision .*inconnu" <(res)
rm -f "$T/cluster.conf" "$T/role"

mkdir -p "$T/state/radius-winbind"; printf '{}' > "$T/state/radius-winbind/joined.json"
deposit "$GOOD" "$PW"; request '{"action":"provision"}'; expect_grep "winbindd de RADIUS configuré sur ce nœud : refusé (un seul winbindd par machine)" "^ko provision .*joint au domaine pour RADIUS" <(res)
rm -rf "$T/state/radius-winbind"
echo "== provisionnement réel (domaine neuf, niveau 2016)"
deposit "$GOOD" "$PW"; t0=$(date +%s); request '{"action":"provision"}'; t1=$(date +%s)
expect_grep "provisionnement réussi" "^ok provision Domaine corp\.example\.test créé" <(res)
note "durée du provisionnement et du premier démarrage : $((t1 - t0)) s"
check_fail "dépôt effacé après usage" test -e "$T/gen/samba-in"
expect_eq "état : provisionné" true "$(st provisioned)"
expect_eq "état : en service" true "$(st active)"
expect_eq "état : niveau du domaine 2016 (7)" 7 "$(st directory.domain_level)"
expect_eq "état : niveau de la forêt 2016 (7)" 7 "$(st directory.forest_level)"
expect_eq "état : niveau du contrôleur 2016 (7)" 7 "$(st directory.dc_level)"
expect_eq "état : schéma 88" 88 "$(st directory.schema)"
expect_eq "état : rôle PDC sur ce contrôleur" DC1 "$(st directory.fsmo.pdc)"
expect_eq "état : sept rôles sur ce contrôleur" 7 "$(python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["directory"]["fsmo"]; print(sum(1 for v in f.values() if v=="DC1"))' "$T/run/samba-status.json")"
expect_eq "état : adresse posée" true "$(st addressUp)"
expect_eq "état : BIND exclu" true "$(st bindExcluded)"
expect_eq "état : LDAPS en écoute" true "$(st listening.ldaps)"
expect_eq "état : DNS du contrôleur en écoute" true "$(st listening.dns)"
expect_eq "état : réseaux clients" '["10.77.5.0/24", "10.20.0.0/16"]' "$(st domain.nets)"
expect_grep "pare-feu : adresse du contrôleur" "^fw set SAMBA_ADDR $ADDR\$" "$T/fw.log"
expect_grep "pare-feu : réseaux clients" '^fw set SAMBA_NETS 10\.77\.5\.0/24,10\.20\.0\.0/16$' "$T/fw.log"
expect_grep "smb.conf : adresse listée (jamais lo)" "^	interfaces = $ADDR\$" "$CONF"
expect_nogrep "smb.conf : pas de « lo »" 'interfaces = .*\blo\b' "$CONF"
expect_grep "smb.conf : pid propre au contrôleur" "^	pid directory = $T/srun\$" "$CONF"
expect_grep "smb.conf : redirecteur = adresse principale (BIND d'Ipnoria)" "^	dns forwarder = $MAIN\$" "$CONF"
expect_eq "chrony absent : heure signée non configurée (état publié), rien écrit" '[false, false]' "$(python3 -c 'import json,sys; n=json.load(open(sys.argv[1]))["ntp"]; print(json.dumps([n["chrony"], n["configured"]]))' "$T/run/samba-status.json")"
check_fail "chrony absent : aucun bloc écrit" test -e "$T/chrony/ipnoria-samba.conf"
expect_grep "smb.conf : socket de signature NTP déclaré" "ntp signd socket directory = $SDIR/ntp_signd" "$SDIR/etc/smb.conf"
expect_eq "dossier du domaine : traversée seule (SYSVOL lisible par les comptes du domaine)" 711 "$(stat -c %a "$SDIR")"
expect_eq "base et secrets du domaine fermés" 700 "$(stat -c %a "$SDIR/private")"
expect_eq "configuration du contrôleur fermée" 700 "$(stat -c %a "$SDIR/etc")"
check_fail "smb.conf sans socket winbindd déplacé (les clients ne le trouveraient pas)" grep -q 'winbindd socket directory' "$SDIR/etc/smb.conf"
if grep -rqF -- "$PW" "$T/run" "$T/gen" "$SDIR/etc" "$T/log" "$T/fw.log" 2>/dev/null; then ko "aucun mot de passe en clair dans l'état, les dépôts, la configuration, les journaux"; else ok "aucun mot de passe en clair dans l'état, les dépôts, la configuration, les journaux"; fi
export LDAPTLS_REQCERT=never
check "LDAPS : liaison avec le mot de passe déposé" ldapsearch -H "ldaps://$ADDR" -x -D "administrator@corp.example.test" -w "$PW" -b "" -s base defaultNamingContext
check_fail "LDAPS : mauvais mot de passe refusé" ldapsearch -H "ldaps://$ADDR" -x -D "administrator@corp.example.test" -w "mauvais-$PW" -b "" -s base
check_fail "LDAP en clair : liaison simple refusée" ldapsearch -H "ldap://$ADDR" -x -D "administrator@corp.example.test" -w "$PW" -b "" -s base
check_fail "rien n'écoute le LDAPS sur l'adresse principale" ldapsearch -H "ldaps://$MAIN" -x -b "" -s base
if command -v dig >/dev/null; then
  expect_grep "DNS du contrôleur : SRV _ldap._tcp" "0 100 389 dc1\.corp\.example\.test\." <(dig +short +time=3 @"$ADDR" _ldap._tcp.corp.example.test SRV)
fi

echo "== RADIUS : PEAP-MSCHAPv2 par le contrôleur hébergé (ntlm_auth réel, sous une identité non privilégiée)"
# FreeRADIUS (absent ici) lance ntlm_auth en tant que « freerad » : on rejoue la ligne exacte du module mschap généré, en tant que nobody:nogroup
RAD="$RFS/usr/local/sbin/ddibuntu-radius"
radenv() { DDI_RADIUS_DIR="$T/radius-etc" DDI_RADIUS_LOCK="$T/radius.lock" DDI_RADIUS_GROUP=nogroup DDI_RADIUS_SYSTEMCTL="$T/bin/systemctl" DDI_RADIUS_AUTHLOG_DIR="$T/radlog" "$@"; }
chmod 0711 "$T"   # dossier du banc (mktemp, 0700) : traversée, comme /var/lib sur l'appliance
"$PY" "$(command -v samba-tool)" user create alice 'Al1ce-Passw0rd!' -H "$SDIR/private/sam.ldb" -s "$CONF" >/dev/null 2>&1
expect_grep "contrôleur : MSCHAPv2 accepté, NTLMv1 toujours refusé" 'ntlm auth = mschapv2-and-ntlmv2-only' "$CONF"
mkdir -p "$T/state/radius-winbind"; printf '{}' > "$T/state/radius-winbind/joined.json"
radenv "$RAD" usedc > "$T/usedc0.out" 2>&1; expect_grep "RADIUS joint au domaine (compte machine) : mode « contrôleur hébergé » refusé" 'retirer d.abord la jonction' "$T/usedc0.out"
rm -f "$T/state/radius-winbind/joined.json"
radenv "$RAD" usedc > "$T/usedc.out" 2>&1
expect_grep "mode « contrôleur hébergé » activé" "passera par le contrôleur de domaine de ce nœud \(corp.example.test, NetBIOS CORP\)" "$T/usedc.out"
expect_grep "configuration cliente : canal du winbindd du contrôleur" "state directory = $SDIR/state" "$T/state/radius-winbind/ntlm-hosted.conf"
expect_eq "configuration cliente lisible par FreeRADIUS (0644), aucun secret" 644 "$(stat -c %a "$T/state/radius-winbind/ntlm-hosted.conf")"
expect_eq "canal privilégié du contrôleur ouvert au groupe de RADIUS (0750)" "nogroup 750" "$(stat -c '%G %a' "$SDIR/state/winbindd_privileged")"
expect_eq "état RADIUS : mode hébergé, winbindd du contrôleur joignable" '[true, true, "CORP"]' "$(python3 -c 'import json,sys; w=json.load(open(sys.argv[1]))["winbind"]; print(json.dumps([w.get("hosted"), w.get("active"), w.get("netbios")]))' "$T/run/radius-status.json")"
# module mschap généré par le même code que le déploiement (check-authz), avec PEAP demandé
AZ="$T/az"; mkdir -p "$AZ"
printf '{"rules":[{"name":"Wi-Fi","action":"accept","kind":"user","groups":["CN=Domain Users,CN=Users,DC=corp,DC=example,DC=test"]}]}\n' > "$AZ/rules.json"
printf '{"urls":["ldaps://dc1.corp.example.test"],"baseDn":"DC=corp,DC=example,DC=test","bindDn":"svc@corp.example.test","bindPassword":"x","tlsRejectUnauthorized":true}\n' > "$AZ/ldap.json"
cp "$SDIR/private/tls/ca.pem" "$AZ/ldap-ca.pem"; printf '{"peap":true,"ttls":false,"netbios":"CORP"}\n' > "$AZ/auth.json"; chmod 0600 "$AZ"/*
printf 'client "wifi" {\n\tipaddr = 10.1.0.2\n\tsecret = "%s"\n\tshortname = wifi\n\trequire_message_authenticator = yes\n\tnas_type = other\n}\n' "$(openssl rand -hex 16)" > "$T/clients.in"
radenv "$RAD" check-authz "$AZ" "$T/clients.in" > "$T/authz.out" 2>&1 || ko "check-authz" "$(tail -n 3 "$T/authz.out" | tr '\n' ' ')"
expect_grep "module mschap : ntlm_auth par la configuration du contrôleur hébergé" "ntlm_auth --configfile=$T/state/radius-winbind/ntlm-hosted.conf --allow-mschapv2 --request-nt-key .* --domain=CORP " "$T/authz.out"
NTLM_LINE="$(sed -n 's/^\tntlm_auth = "\(.*\)"$/\1/p' "$T/authz.out")"
mschap_resp() { "$PY" - "$1" "$2" <<'MSCHAP'
import sys, warnings; warnings.filterwarnings("ignore")
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from samba.crypto import md4_hash_blob
def des(k7, data):
    b = int.from_bytes(k7, "big"); k = bytes((((b >> (56 - 7 * (i + 1))) & 0x7f) << 1) for i in range(8))
    e = Cipher(algorithms.TripleDES(k), modes.ECB()).encryptor(); return e.update(data) + e.finalize()
h = md4_hash_blob(sys.argv[1].encode("utf-16-le")) + bytes(5); c = bytes.fromhex(sys.argv[2])
print((des(h[0:7], c) + des(h[7:14], c) + des(h[14:21], c)).hex())   # ChallengeResponse (RFC 2759), comme le client PEAP
MSCHAP
}
peap_try() {   # $1 = compte, $2 = mot de passe : ligne exacte du module, en tant que nobody:nogroup
  local ch=0123456789abcdef line; line="${NTLM_LINE//%\{control:Tmp-String-9\}/$1}"
  line="${line//%\{%\{mschap:Challenge\}:-00\}/$ch}"; line="${line//%\{%\{mschap:NT-Response\}:-00\}/$(mschap_resp "$2" "$ch")}"
  # shellcheck disable=SC2086
  (cd / && setpriv --reuid=nobody --regid=nogroup --clear-groups $line 2>&1 | tail -n 1)
}
expect_grep "PEAP : bon mot de passe accepté par le contrôleur (clé de session NT renvoyée)" '^NT_KEY: [0-9A-F]{32}$' <(peap_try alice 'Al1ce-Passw0rd!')
expect_grep "PEAP : mauvais mot de passe refusé" 'logon is invalid' <(peap_try alice 'Mauvais-1')
expect_grep "PEAP : compte inconnu refusé" 'logon is invalid|No such user' <(peap_try personne 'Al1ce-Passw0rd!')
chgrp root "$SDIR/state/winbindd_privileged"
expect_grep "sans le groupe sur le canal privilégié : refus (la garde du canal tient)" 'winbind reply failed|Access denied|0xc0000001' <(peap_try alice 'Al1ce-Passw0rd!')
DDI_RADIUS_GROUP=nogroup "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "l'entretien du contrôleur rouvre le canal au groupe de RADIUS" "nogroup 750" "$(stat -c '%G %a' "$SDIR/state/winbindd_privileged")"
expect_grep "…et PEAP repasse" '^NT_KEY: ' <(peap_try alice 'Al1ce-Passw0rd!')
radenv "$RAD" nodc > "$T/nodc.out" 2>&1
expect_grep "retour au mode sans contrôleur" 'ne passe plus par le contrôleur' "$T/nodc.out"
check_fail "configuration cliente retirée" test -e "$T/state/radius-winbind/ntlm-hosted.conf"
radenv "$RAD" check-authz "$AZ" "$T/clients.in" > "$T/authz2.out" 2>&1
expect_nogrep "plus de module mschap sans jonction ni contrôleur" 'ntlm_auth' "$T/authz2.out"

echo "== second provisionnement, réseaux"
deposit "$GOOD" "$PW"; request '{"action":"provision"}'; expect_grep "second provisionnement refusé" "^ko provision .*déjà provisionné" <(res)
rm -rf "$T/gen/samba-in"; mkdir -p "$T/gen/samba-in"; printf '{"nets":["10.0.0.0/4"]}' > "$T/gen/samba-in/nets.json"; request '{"action":"nets"}'; expect_grep "réseaux invalides refusés" "^ko nets" <(res)
mkdir -p "$T/gen/samba-in"; printf '{"nets":["10.30.0.0/24"]}' > "$T/gen/samba-in/nets.json"; : > "$T/fw.log"; request '{"action":"nets"}'
expect_grep "réseaux remplacés" "^ok nets" <(res); expect_grep "pare-feu : nouveaux réseaux" '^fw set SAMBA_NETS 10\.30\.0\.0/24$' "$T/fw.log"
expect_eq "état : réseaux enregistrés" '["10.30.0.0/24"]' "$(st domain.nets)"

echo "== arrêt, redémarrage"
: > "$T/fw.log"; request '{"action":"stop"}'; expect_grep "arrêt" "^ok stop" <(res)
expect_eq "arrêté" false "$(st active)"; expect_eq "adresse retirée" false "$(st addressUp)"
expect_grep "pare-feu refermé" '^fw set SAMBA_NETS $' "$T/fw.log"
request '{"action":"start"}'; expect_grep "redémarrage" "^ok start Contrôleur en service" <(res)
expect_eq "de nouveau en service" true "$(st active)"; expect_eq "adresse reposée" true "$(st addressUp)"
check "LDAPS de nouveau joignable" ldapsearch -H "ldaps://$ADDR" -x -D "administrator@corp.example.test" -w "$PW" -b "" -s base defaultNamingContext
printf 'options { listen-on { any; }; };\n' > "$T/named.conf.options"; request '{"action":"stop"}'; request '{"action":"start"}'
expect_grep "démarrage refusé si le BIND n'exclut plus l'adresse" "^ko start .*déployez la configuration DNS" <(res)
printf 'options {\n  listen-on { !%s; any; };\n};\n' "$ADDR" > "$T/named.conf.options"; request '{"action":"start"}'; expect_grep "démarrage après correction" "^ok start" <(res)

echo "== désinstallation"
mkdir -p "$T/gen/samba-in"; printf '{"realm":"autre.example.test"}' > "$T/gen/samba-in/confirm.json"; request '{"action":"uninstall"}'
expect_grep "mauvaise confirmation refusée" "^ko uninstall .*confirmation" <(res); expect_eq "toujours provisionné" true "$(st provisioned)"
mkdir -p "$T/gen/samba-in"; printf '{"realm":"CORP.example.test"}' > "$T/gen/samba-in/confirm.json"; request '{"action":"uninstall"}'
expect_grep "désinstallation confirmée" "^ok uninstall .*mis de côté 14 jours" <(res)
expect_eq "plus de domaine" false "$(st provisioned)"; expect_eq "domaine mis de côté" 1 "$(st removed)"
expect_eq "mise de côté en 0700" 700 "$(stat -c %a "$(find "$T/state/samba-removed" -mindepth 1 -maxdepth 1 -type d | head -n1)")"
check_fail "contrôleur arrêté après désinstallation" "$T/bin/systemctl" is-active ddibuntu-samba.service
check_fail "adresse retirée après désinstallation" bash -c "ip -4 -o addr show | grep -qw $ADDR"

echo "== pare-feu réel (rendu, nft -c)"
FWX="$RFS/usr/local/sbin/ddibuntu-fw"; export DDI_FW_CONF="$T/fw.conf" DDI_NFT_FILE="$T/fw.nft" DDI_FW_STATE="$T/fwstate"; mkdir -p "$T/fwstate"
"$FWX" set SAMBA_ADDR "$ADDR" >/dev/null && "$FWX" set SAMBA_NETS "10.77.5.0/24, 10.20.0.0/16" >/dev/null
"$FWX" render > "$T/r.nft"
expect_grep "règle TCP limitée à l'adresse du contrôleur" "ip saddr @samba4 ip daddr $ADDR tcp dport \{ 53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269, 49152-65535 \} accept" "$T/r.nft"
expect_grep "règle UDP (dont NTP 123) limitée à l'adresse du contrôleur" "ip saddr @samba4 ip daddr $ADDR udp dport \{ 53, 88, 123, 137, 138, 389, 464 \} accept" "$T/r.nft"
if command -v nft >/dev/null; then check "syntaxe nftables" nft -c -f "$T/r.nft"; else note "nft absent : syntaxe non contrôlée"; fi
check_fail "réseau IPv6 refusé" "$FWX" set SAMBA_NETS "2001:db8::/32"
check_fail "adresse piégée refusée" "$FWX" set SAMBA_ADDR "10.0.0.1 tcp dport 22 accept"
"$FWX" set SAMBA_NETS "" >/dev/null; "$FWX" render > "$T/r2.nft"; expect_nogrep "sans réseau : aucune règle du contrôleur" 'samba4 ip daddr' "$T/r2.nft"
finish
