#!/usr/bin/env bash
# b48-samba-join-live.sh — second contrôleur (B2.1) sur deux « nœuds » simulés sur la même machine, avec un VRAI Samba chacun et un résolveur
# DNS ÉTRANGER et injoignable (comme les serveurs DNS de l'installation d'une appliance, qui ne connaissent pas le domaine) : jonction refusée
# (dépôts piégés, mauvais mot de passe : rien ne reste, ni sur le nœud ni dans l'annuaire), jonction réelle, krb5.conf propre à chaque contrôleur
# (KDC nommés) et bloc géré de /etc/hosts (noms et noms GUID._msdcs), réplication dans les deux sens SANS commande manuelle, état de
# réplication lu avec le compte machine, entretien du premier nœud (nouveau KDC, redémarrage), transfert des sept rôles, désinstallation
# d'un contrôleur parmi deux (rétrogradation), puis du dernier ; aucun mot de passe dans les fichiers, l'état ou les journaux.
# Prérequis : ceux de b47 ; /etc/hosts et /etc/resolv.conf sont modifiés pendant l'essai et restaurés à la fin.
set -u
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

SMB_CMD="$RFS/usr/local/sbin/ddibuntu-samba"
skip() { echo "SKIP: $*"; printf 'RESULT %s pass=0 fail=0 (ignorée)\n' "$T_NAME"; exit 0; }
[[ "$(id -u)" -eq 0 ]] || skip "root requis"
for b in /usr/sbin/samba samba-tool ldapsearch ip; do command -v "$b" >/dev/null || skip "$b absent"; done
[[ -d /usr/share/samba/setup ]] || skip "paquet samba-ad-provision absent"
PY=""; for p in /usr/bin/python3.12 /usr/bin/python3; do [[ -x "$p" ]] && "$p" -c 'import ldb, samba' 2>/dev/null && { PY="$p"; break; }; done
[[ -n "$PY" ]] || skip "aucun Python avec les modules de Samba"

MAIN=10.77.7.1; A1=10.77.7.50; A2=10.77.7.51; REALM=lab2.example.test
T="$T_TMP"; chmod 0711 "$T"; cp /etc/hosts "$T/hosts.orig"; cp /etc/resolv.conf "$T/resolv.orig"
ip addr add "$MAIN/24" dev lo || skip "adresse de test impossible à poser"
printf 'nameserver 192.0.2.254\noptions timeout:1 attempts:1\n' > /etc/resolv.conf

# un « nœud » = un jeu de dossiers et sa doublure de systemctl (ExecStartPre, samba avec KRB5_CONFIG, ExecStopPost)
mknode() {   # $1 = nom
  local n="$1" D="$T/$1"; mkdir -p "$D/gen" "$D/run" "$D/state" "$D/srun" "$D/log" "$D/bin"
  cat > "$D/bin/systemctl" <<'EOF'
#!/bin/bash
S="$DDI_STATE_DIR/fake-systemd"; mkdir -p "$S"; act="$1"; [[ "${2:-}" = --quiet ]] && shift; [[ "${2:-}" = --now ]] && { now=1; shift; } || now=0
pid() { cat "$DDI_SAMBA_RUNDIR/samba.pid" 2>/dev/null; }
alive() { local p; p="$(pid)"; [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; }
stop() { local p; p="$(pid)"; if [[ -n "$p" ]]; then kill "$p" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$p" 2>/dev/null || break; sleep 0.3; done; fi; rm -f "$DDI_SAMBA_RUNDIR/samba.pid"; "$SMB_CMD" net-down; }
echo "$act" >> "$S/calls"
case "$act" in
  enable) touch "$S/enabled" ;;
  disable) rm -f "$S/enabled"; [[ "$now" = 1 ]] && stop ;;
  restart) stop; "$SMB_CMD" net-up || exit 1; ( KRB5_CONFIG="$DDI_STATE_DIR/samba/etc/krb5.conf" RESOLV_CONF="$DDI_STATE_DIR/samba/etc/resolv.conf" setsid nohup /usr/sbin/samba -s "$DDI_STATE_DIR/samba/etc/smb.conf" -D </dev/null >/dev/null 2>&1 9>&- & ); for _ in $(seq 1 40); do alive && exit 0; sleep 0.25; done; exit 1 ;;
  is-active) alive ;;
  is-enabled) [[ -f "$S/enabled" ]] ;;
esac
EOF
  printf '#!/bin/bash\necho "fw $*" >> "%s/fw.log"\n' "$D" > "$D/bin/fw"; chmod +x "$D/bin/"*
  printf 'options {\n  listen-on { !%s; !%s; any; };\n};\n' "$A1" "$A2" > "$D/named.conf.options"
}
mknode n1; mknode n2
on() {   # $1 = nœud, puis la commande, avec l'environnement de ce nœud
  local n="$1" D="$T/$1"; shift
  env DDI_LIBDIR="$RFS/usr/local/lib/ddibuntu" DDI_GENERATED_DIR="$D/gen" DDI_RUN_DIR="$D/run" DDI_STATE_DIR="$D/state" DDI_SAMBA_RUNDIR="$D/srun" \
    DDI_SAMBA_LOGDIR="$D/log" DDI_SAMBA_SYSTEMCTL="$D/bin/systemctl" DDI_FW_BIN="$D/bin/fw" DDI_SAMBA_BIND_OPTS="$D/named.conf.options" DDI_SAMBA_IFACE=lo \
    DDI_CLUSTER_CONF="$D/cluster.conf" DDI_SAMBA_LOCK="$D/lock" DDI_ARPING=/nonexistent DDI_SAMBA_PYTHON="$PY" DDI_CONF_FILE="$D/ddibuntu.conf" \
    DDI_SAMBA_READY_WAIT=90 DDI_SAMBA_HELPER_ROOTS="$D" SMB_CMD="$SMB_CMD" \
    DDI_SAMBA_TEST_WINBIND_DIR="$([[ "$n" = n2 ]] && printf '%s' "$D/srun/winbindd")" DDI_CHRONYD=/bin/true DDI_CHRONY_CONFD="$D/chrony" "$@"
}
cleanup() {
  for n in n1 n2; do on "$n" "$T/$n/bin/systemctl" disable --now ddibuntu-samba.service >/dev/null 2>&1; done
  cp "$T/hosts.orig" /etc/hosts; cp "$T/resolv.orig" /etc/resolv.conf
  ip addr del "$MAIN/24" dev lo >/dev/null 2>&1; ip addr del "$A1/32" dev lo >/dev/null 2>&1; ip addr del "$A2/32" dev lo >/dev/null 2>&1; ip addr del 10.77.7.52/32 dev lo >/dev/null 2>&1; rm -rf "$T_TMP"
}
trap cleanup EXIT; trap "exit 143" INT TERM   # une interruption restaure aussi /etc/hosts et /etc/resolv.conf

export LDAPTLS_REQCERT=never   # certificat auto-signé de Samba (le LDAPS par la PKI d'Ipnoria n'est pas encore branché)
PW='Kx7-Ctrl-Passw0rd-9!'   # sans le nom du domaine (LAB2) ni des contrôleurs : la règle de root le refuserait
request() { printf '{"action":"%s"}' "$2" > "$T/$1/gen/.samba-request"; on "$1" "$SMB_CMD" request >/dev/null 2>&1; }
res() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(("ok" if d["ok"] else "ko") + " " + d["action"] + " " + d["message"])' "$T/$1/run/samba-result.json"; }
st() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v = v.get(k) if isinstance(v, dict) else (v[int(k)] if isinstance(v, list) and k.isdigit() and int(k) < len(v) else None)
print(json.dumps(v) if not isinstance(v, str) else v)' "$T/$1/run/samba-status.json" "$2"; }
deposit() {   # $1 = nœud, $2 = fichier, $3 = contenu, [$4 = mot de passe]
  rm -rf "$T/$1/gen/samba-in"; mkdir -p "$T/$1/gen/samba-in"; printf '%s' "$3" > "$T/$1/gen/samba-in/$2"
  [[ -n "${4:-}" ]] && printf '%s' "$4" > "$T/$1/gen/samba-in/admin.pw"; return 0
}
# B2.2 : la jonction se fait avec un compte d'administration du domaine choisi (membre de « Domain Admins »), pas forcément Administrator
MIGPW='Mg4-Migr-Passw0rd-7!'
JOIN='{"realm":"lab2.example.test","netbios":"LAB2","dc":"dc2","address":"10.77.7.51","nets":["10.77.7.0/24"],"level":"2016","server":"10.77.7.50","account":"adm-mig"}'
SAM() { "$PY" "$(command -v samba-tool)" "$@"; }
has_user() { ldbsearch -H "$T/$1/state/samba/private/sam.ldb" "(sAMAccountName=$2)" dn 2>/dev/null | grep -c '^dn:'; }
wait_user() { local _i; for _i in $(seq 1 "${3:-90}"); do [[ "$(has_user "$1" "$2")" = 1 ]] && return 0; sleep 1; done; return 1; }

echo "== nœud 1 : domaine neuf"
deposit n1 provision.json '{"realm":"lab2.example.test","netbios":"LAB2","dc":"dc1","address":"10.77.7.50","nets":["10.77.7.0/24"],"level":"2016"}' "$PW"
request n1 provision; expect_grep "provisionnement du nœud 1" '^ok provision Domaine lab2' <(res n1)
expect_grep "krb5.conf du contrôleur 1 : KDC nommé" "^		kdc = $A1\$" "$T/n1/state/samba/etc/krb5.conf"
expect_grep "krb5.conf : aucune recherche DNS du KDC" 'dns_lookup_kdc = false' "$T/n1/state/samba/etc/krb5.conf"
expect_grep "/etc/hosts : bloc géré avec dc1 et son nom GUID._msdcs" "^$A1	dc1\.$REALM dc1 [0-9a-f-]{36}\._msdcs\.$REALM\$" /etc/hosts
expect_grep "/etc/hosts : le reste du fichier est conservé" "$(head -n1 "$T/hosts.orig" | sed 's/[.[\*^$]/\\&/g')" /etc/hosts
check_fail "/etc/krb5.conf jamais modifié" grep -q "$REALM" /etc/krb5.conf

echo "== compte d'administration de la jonction (B2.2), créé sur le nœud 1"
SAM user create adm-mig "$MIGPW" -H "ldap://$A1" -U Administrator --password="$PW" >/dev/null 2>&1
SAM group addmembers "Domain Admins" adm-mig -H "ldap://$A1" -U Administrator --password="$PW" >/dev/null 2>&1
check "adm-mig membre de Domain Admins" sh -c "\"$PY\" \"$(command -v samba-tool)\" group listmembers 'Domain Admins' -H ldap://$A1 -U Administrator --password='$PW' 2>/dev/null | grep -qx adm-mig"

echo "== nœud 2 : jonctions refusées"
for case in 'd["server"]="10.77.7.51"' 'd["server"]="127.0.0.1"' 'd["realm"]="lab2"' 'd["extra"]=1' 'd["address"]="10.77.7.1"' 'd["account"]="adm;id"' 'd["account"]="-U"'; do
  deposit n2 join.json "$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); exec(sys.argv[2]); print(json.dumps(d))' "$JOIN" "$case")" "$PW"
  request n2 join; expect_grep "jonction refusée : $case" '^ko join' <(res n2)
done
deposit n2 join.json "$JOIN"; request n2 join; expect_grep "jonction refusée sans mot de passe" '^ko join' <(res n2)
deposit n2 join.json "$JOIN" "$PW"; ln -sf /etc/hostname "$T/n2/gen/samba-in/admin.pw"; request n2 join; expect_grep "mot de passe en lien symbolique refusé" '^ko join' <(res n2)
deposit n2 join.json "$JOIN" "$PW"; request n2 join
expect_grep "mot de passe d'Administrator pour le compte adm-mig : refusé (le compte de join.json est bien celui utilisé)" '^ko join .*échec de samba-tool domain join' <(res n2)
deposit n2 join.json "$JOIN" "mauvais-$MIGPW"; request n2 join
expect_grep "mauvais mot de passe : jonction refusée par le domaine" '^ko join .*échec de samba-tool domain join' <(res n2)
check_fail "rien ne reste sur le nœud 2" test -e "$T/n2/state/samba"
expect_eq "l'annuaire ne connaît toujours qu'un contrôleur" '["DC1"]' "$(on n1 "$SMB_CMD" status >/dev/null 2>&1; st n1 directory.dcs)"

echo "== nœud 2 : jonction réelle (résolveur étranger)"
deposit n2 join.json "$JOIN" "$MIGPW"; t0=$(date +%s); request n2 join; t1=$(date +%s)
expect_grep "jonction réussie" '^ok join Contrôleur dc2 joint au domaine lab2\.example\.test' <(res n2)
note "durée de la jonction et du premier démarrage : $((t1 - t0)) s"
check_fail "dépôt (mot de passe) effacé" test -e "$T/n2/gen/samba-in"
expect_eq "nœud 2 : mode « join »" join "$(st n2 domain.mode)"
expect_eq "nœud 2 : compte de jonction noté (sans secret)" adm-mig "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["account"])' "$T/n2/state/samba/etc/ipnoria-samba.json")"
expect_eq "nœud 2 : deux contrôleurs dans l'annuaire" '["DC1", "DC2"]' "$(st n2 directory.dcs)"
expect_eq "nœud 2 : en service" true "$(st n2 active)"
expect_eq "nœud 2 : LDAPS en écoute" true "$(st n2 listening.ldaps)"
expect_eq "nœud 2 : les deux pairs avec leur adresse" "[[\"$A1\"], [\"$A2\"]]" "$(python3 -c 'import json,sys; print(json.dumps([p["addresses"] for p in json.load(open(sys.argv[1]))["peers"]]))' "$T/n2/run/samba-status.json")"
expect_grep "krb5.conf du nœud 2 : son KDC d'abord" "^		kdc = $A2\$" "$T/n2/state/samba/etc/krb5.conf"
expect_grep "krb5.conf du nœud 2 : le KDC du nœud 1 ensuite" "^		kdc = $A1\$" "$T/n2/state/samba/etc/krb5.conf"
expect_grep "/etc/hosts : dc2 et son nom GUID._msdcs" "^$A2	dc2\.$REALM dc2 [0-9a-f-]{36}\._msdcs\.$REALM\$" /etc/hosts
expect_eq "/etc/hosts : un seul bloc géré" 1 "$(grep -c '^# BEGIN ipnoria-samba' /etc/hosts)"

echo "== nœud 1 : entretien (nouveau KDC, redémarrage)"
on n1 "$SMB_CMD" maintain >/dev/null 2>&1
expect_grep "krb5.conf du nœud 1 : KDC du nœud 2 ajouté" "^		kdc = $A2\$" "$T/n1/state/samba/etc/krb5.conf"
expect_eq "nœud 1 : redémarré une fois par l'entretien" 1 "$(grep -c '^restart$' "$T/n1/state/fake-systemd/calls" | awk '{print $1-1}')"
on n1 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "second entretien sans changement : pas de redémarrage" 1 "$(grep -c '^restart$' "$T/n1/state/fake-systemd/calls" | awk '{print $1-1}')"
for _ in $(seq 1 30); do listening_ok=$(on n1 "$SMB_CMD" status >/dev/null 2>&1; st n1 listening.ldaps); [[ "$listening_ok" = true ]] && break; sleep 1; done
expect_eq "nœud 1 de nouveau en service après l'entretien" true "$listening_ok"

echo "== réplication sans commande manuelle"
SAM user create r-from-dc1 'R1-Passw0rd-123!' -H "ldap://$A1" -U Administrator --password="$PW" >/dev/null 2>&1
t0=$(date +%s); if wait_user n2 r-from-dc1 120; then ok "dc1 → dc2 en $(( $(date +%s) - t0 )) s"; else ko "dc1 → dc2 : utilisateur absent après 120 s"; fi
SAM user create r-from-dc2 'R2-Passw0rd-123!' -H "ldap://$A2" -U Administrator --password="$PW" >/dev/null 2>&1
t0=$(date +%s); if wait_user n1 r-from-dc2 120; then ok "dc2 → dc1 en $(( $(date +%s) - t0 )) s"; else ko "dc2 → dc1 : utilisateur absent après 120 s"; fi
on n2 "$SMB_CMD" status >/dev/null 2>&1
expect_eq "état de réplication lu (compte machine)" true "$(st n2 replication.ok)"
if [[ "$(st n2 replication.ok)" != true ]]; then note "diagnostic : $(on n2 env KRB5_CONFIG="$T/n2/state/samba/etc/krb5.conf" "$PY" -I "$RFS/usr/local/lib/ddibuntu/samba-helper.py" replication "$T/n2/state/samba/etc/smb.conf" 2>&1 | tail -n 3 | tr '\n' ' ' | cut -c1-400) ; actif=$(st n2 active)"; fi
# un échec peut rester compté sur une partition sans modification (tirage tombé pendant le redémarrage du nœud 1 par l'entretien) :
# il disparaît au succès suivant de CETTE partition ; ce qui compte est un dernier succès pour chacune (la console regarde son âge)
expect_eq "chaque partition du nœud 2 a un dernier succès" 0 "$(python3 -c 'import json,sys; print(sum(1 for p in json.load(open(sys.argv[1]))["replication"]["partitions"] if not p["lastSuccess"] or "NTTIME(0)" in p["lastSuccess"]))' "$T/n2/run/samba-status.json")"
note "échecs consécutifs encore comptés sur le nœud 2 : $(python3 -c 'import json,sys; print(sum(p["failures"] for p in json.load(open(sys.argv[1]))["replication"]["partitions"]))' "$T/n2/run/samba-status.json")"
expect_eq "cinq partitions répliquées" 5 "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["replication"]["partitions"]))' "$T/n2/run/samba-status.json")"

echo "== reprise d'annuaire (B5.0) écrite sur le nœud 1 pendant que Samba tourne, répliquée vers le nœud 2"
IPLAN='{"version":1,"source":{"domainDn":"DC=old,DC=example,DC=test","realm":"old.example.test"},"at":1765000000000,"ous":[{"id":"00000000000000000000000000000001","name":"Repris","parent":null,"attrs":{}}],"groups":[{"id":"00000000000000000000000000000002","sam":"g-repris","name":"g-repris","parent":"00000000000000000000000000000001","groupType":-2147483646,"members":["00000000000000000000000000000003"],"attrs":{}}],"users":[{"id":"00000000000000000000000000000003","sam":"u-repris","name":"Utilisateur Repris","parent":"00000000000000000000000000000001","upn":"u.repris","manager":null,"sourceEnabled":true,"attrs":{"title":"Essai"}}]}'
rm -rf "$T/n1/gen/samba-in"; mkdir -p "$T/n1/gen/samba-in"; printf '%s' "$IPLAN" > "$T/n1/gen/samba-in/plan.json"; printf '{"mode":"preview"}' > "$T/n1/gen/samba-in/import.json"
ISUM="$(printf '%s' "$IPLAN" | sha256sum | cut -d' ' -f1)"; request n1 import
expect_grep "aperçu sur un contrôleur en service" '^ok import Aperçu : 3 création' <(res n1)
mkdir -p "$T/n1/gen/samba-in"; printf '%s' "$IPLAN" > "$T/n1/gen/samba-in/plan.json"; printf '{"mode":"apply","sha256":"%s"}' "$ISUM" > "$T/n1/gen/samba-in/import.json"; request n1 import
expect_grep "reprise appliquée sur un contrôleur en service" '^ok import Reprise appliquée : 3 création' <(res n1)
t0=$(date +%s); if wait_user n2 u-repris 120; then ok "compte repris répliqué vers le nœud 2 en $(( $(date +%s) - t0 )) s"; else ko "compte repris absent du nœud 2 après 120 s"; fi
expect_eq "compte repris désactivé sur le nœud 2" "514" "$(ldbsearch -H "$T/n2/state/samba/private/sam.ldb" '(sAMAccountName=u-repris)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p')"
check_fail "compte repris : aucune ouverture de session possible" ldapsearch -H "ldaps://$A1" -x -D "u.repris@$REALM" -w 'x' -b "" -s base
# B5.1 : activation avec un mot de passe temporaire, sur un contrôleur en service ; le contrôleur répond « mot de passe à changer » (773)
TPW='Tmp-Kx7m-Pq4r-Zt9w'
rm -rf "$T/n1/gen/samba-in"; mkdir -p "$T/n1/gen/samba-in"; printf '{"mode":"activate"}' > "$T/n1/gen/samba-in/import.json"
printf '{"users":[{"id":"00000000000000000000000000000003","password":"%s"}]}' "$TPW" > "$T/n1/gen/samba-in/accounts.json"; request n1 import
expect_grep "activation sur un contrôleur en service" '^ok import Activation : 1 compte' <(res n1)
bindmsg() { LDAPTLS_REQCERT=never ldapwhoami -H "ldaps://$1" -x -D "u.repris@$REALM" -w "$2" 2>&1 | tr '\n' ' '; }
expect_grep "mot de passe temporaire reconnu, à changer (773)" 'data 773' <(bindmsg "$A1" "$TPW")
expect_grep "autre mot de passe refusé (52e)" 'data 52e' <(bindmsg "$A1" 'Autre-Mot-de-passe-9')
t0=$(date +%s); while (( $(date +%s) - t0 < 60 )) && ! bindmsg "$A2" "$TPW" | grep -q 'data 773'; do sleep 2; done
expect_grep "mot de passe temporaire répliqué vers le nœud 2" 'data 773' <(bindmsg "$A2" "$TPW")
rm -rf "$T/n1/gen/samba-in"; mkdir -p "$T/n1/gen/samba-in"; printf '{"mode":"deactivate"}' > "$T/n1/gen/samba-in/import.json"
printf '{"ids":["00000000000000000000000000000003"]}' > "$T/n1/gen/samba-in/accounts.json"; request n1 import
expect_grep "désactivation sur un contrôleur en service" '^ok import Désactivation : 1 compte' <(res n1)
expect_grep "compte désactivé : ouverture de session refusée (533)" 'data 533' <(bindmsg "$A1" "$TPW")
expect_nogrep "mot de passe temporaire absent des journaux et de l'état" "$TPW" "$T/n1/run/samba-accounts.json" "$T/n1/run/samba-result.json" "$T/n1/log"/*
# B5.2 : compte de poste préparé avec un mot de passe de jonction à usage unique ; le KDC délivre un ticket au poste avec ce mot de passe,
# puis le poste change lui-même son mot de passe (ce que fait Windows en rejoignant) : Ipnoria le voit joint et refuse de le réinitialiser
OTP='Otp-Kx7m-Pq4r-Zt9w-48'; CC="FILE:$T/cc-poste"
# client d'essai : la configuration du contrôleur, plus le serveur de changement de mot de passe (inutile à Samba lui-même)
KC="$T/krb5-poste.conf"; sed "s|^\(\t\tkdc = $A1\)$|\1\n\t\tkpasswd_server = $A1|" "$T/n1/state/samba/etc/krb5.conf" > "$KC"
stage_pc() { rm -rf "$T/n1/gen/samba-in"; mkdir -p "$T/n1/gen/samba-in"; printf '{"mode":"stage"}' > "$T/n1/gen/samba-in/import.json"
  printf '{"computers":[{"id":"00000000000000000000000000000050","sam":"pc-essai","parent":"00000000000000000000000000000001","password":"%s"}]}' "$1" > "$T/n1/gen/samba-in/accounts.json"; request n1 import; }
stage_pc "$OTP"; expect_grep "poste préparé sur un contrôleur en service" '^ok import Préparation : 1 poste' <(res n1)
if printf '%s\n' "$OTP" | KRB5_CONFIG="$KC" KRB5CCNAME="$CC" kinit --password-file=STDIN "PC-ESSAI\$@${REALM^^}" >/dev/null 2>&1 \
   || printf '%s\n' "$OTP" | KRB5_CONFIG="$KC" KRB5CCNAME="$CC" kinit "PC-ESSAI\$@${REALM^^}" >/dev/null 2>&1; then ok "ticket Kerberos du poste avec le mot de passe de jonction"; else ko "ticket Kerberos du poste refusé"; fi
NEWPW='Poste-Nouveau-Mdp-Machine-2026-xyz'
if printf '%s\n%s\n%s\n' "$OTP" "$NEWPW" "$NEWPW" | KRB5_CONFIG="$KC" KRB5CCNAME="$CC" kpasswd "PC-ESSAI\$@${REALM^^}" >/dev/null 2>&1; then ok "le poste change lui-même son mot de passe (comme à la jonction)"; else ko "changement de mot de passe par le poste refusé"; fi
rm -rf "$T/n1/gen/samba-in"; mkdir -p "$T/n1/gen/samba-in"; printf '{"mode":"computers"}' > "$T/n1/gen/samba-in/import.json"; request n1 import
expect_eq "poste vu joint" "True" "$(python3 -c 'import json,sys; print([x for x in json.load(open(sys.argv[1]))["computers"] if x["sam"]=="PC-ESSAI"][0]["joined"])' "$T/n1/run/samba-computers.json")"
stage_pc 'Otp-Autre-Mdp-Kx7m-99'; expect_eq "poste joint : nouvelle préparation refusée" "already_joined" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["results"][0].get("error"))' "$T/n1/run/samba-computers.json")"
if printf '%s\n' "$NEWPW" | KRB5_CONFIG="$KC" KRB5CCNAME="$CC" kinit "PC-ESSAI\$@${REALM^^}" >/dev/null 2>&1; then ok "relation du poste intacte (son mot de passe vaut toujours)"; else ko "relation du poste cassée"; fi

echo "== heure signée (MS-SNTP) : bloc de chrony et signature par Samba (client du socket ntp_signd, comme chrony)"
on n1 "$SMB_CMD" maintain >/dev/null 2>&1
expect_grep "bloc chrony : socket de signature du contrôleur" "^ntpsigndsocket $T/n1/state/samba/ntp_signd\$" "$T/n1/chrony/ipnoria-samba.conf"
expect_grep "bloc chrony : réseaux clients autorisés" '^allow 10\.77\.7\.0/24$' "$T/n1/chrony/ipnoria-samba.conf"
expect_grep "smb.conf : dossier du socket de signature" "ntp signd socket directory = $T/n1/state/samba/ntp_signd" "$T/n1/state/samba/etc/smb.conf"
expect_eq "dossier du socket fermé aux autres (0750)" 750 "$(stat -c %a "$T/n1/state/samba/ntp_signd")"
expect_eq "état : heure signée configurée, socket présent" '[true, true]' "$(python3 -c 'import json,sys; n=json.load(open(sys.argv[1]))["ntp"]; print(json.dumps([n["configured"], n["signd"]]))' "$T/n1/run/samba-status.json")"
RID="$(ldbsearch -H "$T/n1/state/samba/private/sam.ldb" '(sAMAccountName=PC-ESSAI$)' objectSid 2>/dev/null | sed -n 's/^objectSid: .*-\([0-9]*\)$/\1/p')"
signd() {   # $1 = RID, $2 = mot de passe attendu → « ok » si la réponse est signée avec la clé de ce compte (MD5(NTOWF || 48 octets NTP))
  "$PY" - "$T/n1/state/samba/ntp_signd/socket" "$1" "$2" <<'PYEOF'
import hashlib, socket, struct, sys
from samba.crypto import md4_hash_blob
path, rid, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ntp = bytes([0x23]) + bytes(47)                                    # requête NTP v4 client, 48 octets
body = struct.pack(">IIH", 0, 0, 7) + b"\0\0" + struct.pack("<I", rid) + ntp   # chrony envoie sa réponse NTP (48 octets) ; Samba y ajoute clé et empreinte
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10); s.connect(path)
s.sendall(struct.pack(">I", len(body)) + body)
def rd(n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise SystemExit("fermé")
        b += c
    return b
n = struct.unpack(">I", rd(4))[0]; r = rd(n)
op = struct.unpack(">I", r[4:8])[0]
if op != 3: print("refus op=%d" % op); raise SystemExit(0)
pkt = r[-68:]; keyid = struct.unpack("<I", pkt[48:52])[0]
want = hashlib.md5(md4_hash_blob(pw.encode("utf-16-le")) + pkt[:48]).digest()
print("ok" if keyid == rid and pkt[52:] == want else "signature fausse")
PYEOF
}
[[ -n "$RID" ]] && ok "RID du poste : $RID" || ko "RID du poste introuvable"
expect_eq "réponse NTP signée avec la clé du compte machine du poste" ok "$(signd "$RID" "$NEWPW" 2>&1 | tail -n 1)"
expect_eq "un autre mot de passe ne vérifie pas la signature" "signature fausse" "$(signd "$RID" 'Autre-Mot-De-Passe-1' 2>&1 | tail -n 1)"
expect_grep "compte inexistant : signature refusée par Samba" '^(refus|fermé)' <(signd 999999 x 2>&1 | tail -n 1)
# chrony RÉEL avec le bloc généré (si installé) : requête MS-SNTP en UDP, comme un poste Windows (paquet NTP + RID + 16 octets nuls)
if command -v chronyd >/dev/null && getent group _chrony >/dev/null; then
  printf 'port 11123\nbindaddress %s\ncmdport 0\npidfile %s/chronyd.pid\nlocal stratum 10\nconfdir %s/n1/chrony\n' "$A1" "$T" "$T" > "$T/chrony-test.conf"
  chronyd -x -f "$T/chrony-test.conf" -l "$T/chronyd.log" >/dev/null 2>&1
  for _ in $(seq 1 20); do [[ -s "$T/chronyd.pid" ]] && break; sleep 0.3; done; sleep 1
  sntp() { "$PY" - "$A1" "$1" "$2" <<'SNTPEOF'
import hashlib, socket, struct, sys
from samba.crypto import md4_hash_blob
addr, rid, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3]
# NTP v3, mode client (0x1b) comme w32time : chrony ignore un paquet v4 suivi de ces 20 octets (vu au banc)
req = bytes([0x1b]) + bytes(39) + struct.pack(">Q", 0x0123456789abcdef) + struct.pack("<I", rid) + bytes(16)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5); s.sendto(req, (addr, 11123))
try: r, _ = s.recvfrom(1024)
except socket.timeout: print("pas de réponse"); raise SystemExit(0)
if len(r) != 68: print("réponse de %d octets (non signée)" % len(r)); raise SystemExit(0)
ok = struct.unpack("<I", r[48:52])[0] == rid and r[52:] == hashlib.md5(md4_hash_blob(pw.encode("utf-16-le")) + r[:48]).digest()
print("ok" if ok else "signature fausse")
SNTPEOF
  }
  expect_eq "chrony réel : réponse MS-SNTP signée par Samba, vérifiée avec la clé du poste" ok "$(sntp "$RID" "$NEWPW" 2>&1 | tail -n 1)"
  expect_eq "chrony réel : un autre mot de passe ne vérifie pas la signature" "signature fausse" "$(sntp "$RID" 'Autre-Mot-De-Passe-1' 2>&1 | tail -n 1)"
  kill "$(cat "$T/chronyd.pid" 2>/dev/null)" 2>/dev/null || true
else
  note "chrony absent : essai réel du service de temps ignoré"
fi

echo "== SYSVOL (B3) : copie à sens unique du nœud 1 (source, comme un contrôleur Windows) vers le nœud 2"
SV1="$T/n1/state/samba/state/sysvol/$REALM"; SV2="$T/n2/state/samba/state/sysvol/$REALM"
SAM gpo create "GPO-Essai-Sysvol" -H "ldap://$A1" -s "$T/n1/state/samba/etc/smb.conf" -U Administrator --password="$PW" > "$T/gpo-create.log" 2>&1 || note "gpo create : $(tail -n 3 "$T/gpo-create.log" | tr '\n' ' ')"
GPO=""; for g in "$SV1/Policies"/*; do g="${g##*/}"; case "${g^^}" in *31B2F340*|*6AC1786C*) ;; *) GPO="$g"; break ;; esac; done
[[ -n "$GPO" ]] && ok "stratégie de test créée sur le nœud 1 ($GPO)" || ko "stratégie de test absente du SYSVOL du nœud 1"
# l'objet de la stratégie doit être répliqué : sysvolcheck et la comparaison ne voient que les stratégies connues de l'annuaire local
for _ in $(seq 1 60); do ldbsearch -H "$T/n2/state/samba/private/sam.ldb" "(cn=$GPO)" dn 2>/dev/null | grep -q '^dn:' && break; sleep 1; done
mkdir -p "$SV1/scripts"; printf 'echo ouverture de session\r\n' > "$SV1/scripts/logon.cmd"
SVP() { mkdir -p "$T/n2/gen/samba-in"; printf '%s' "$1" > "$T/n2/gen/samba-in/sysvol.json"; [[ -n "${2:-}" ]] && printf '%s' "$2" > "$T/n2/gen/samba-in/admin.pw"; request n2 sysvol; }
svj() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v = v.get(k) if isinstance(v, dict) else (len(v) if k == "len" else None)
print(json.dumps(v) if not isinstance(v, str) else v)' "$T/n2/run/samba-sysvol.json" "$1"; }
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"check"}'
expect_grep "contrôle avant copie" '^ok sysvol SYSVOL : ' <(res n2)
expect_eq "avant copie : stratégies de l'annuaire sans dossier sur le nœud 2" 3 "$(svj check.missingFolders.len)"
for case in '{"mode":"pull","server":"10.77.7.51"}' '{"mode":"pull","server":"10.77.7.99"}' '{"mode":"pull","server":"10.77.7.50","x":1}' '{"mode":"pull","server":"127.0.0.1"}'; do
  rm -rf "$T/n2/gen/samba-in"; SVP "$case" "$MIGPW"; expect_grep "copie refusée : $case" '^ko sysvol' <(res n2)
done
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"pull","server":"10.77.7.50"}'; expect_grep "copie refusée sans mot de passe" '^ko sysvol .*mot de passe' <(res n2)
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"pull","server":"10.77.7.50"}' "mauvais-$MIGPW"; expect_grep "mauvais mot de passe : connexion SMB refusée" '^ko sysvol .*connexion SMB' <(res n2)
# B3 : un compte de « Domain Admins » (pas Administrator, seul associé à root) lit SYSVOL : dossiers du contrôleur traversables (0711)
expect_grep "SYSVOL lisible par un compte du domaine autre qu'Administrator" 'Policies' <(cd /tmp && timeout 30 smbclient "//$A1/sysvol" -s "$T/n1/state/samba/etc/smb.conf" -U "LAB2\\adm-mig%$MIGPW" -c "ls $REALM\\*" 2>&1)
expect_eq "dossier du contrôleur : traversée seule" 711 "$(stat -c %a "$T/n1/state/samba")"
expect_eq "base et secrets toujours fermés" 700 "$(stat -c %a "$T/n1/state/samba/private")"
check_fail "rien de copié après les refus" test -e "$SV2/Policies/$GPO"
rm -rf "$T/n2/gen/samba-in"; t0=$(date +%s); SVP '{"mode":"pull","server":"10.77.7.50"}' "$MIGPW"
expect_grep "copie réussie" '^ok sysvol SYSVOL copié depuis DC1' <(res n2)
note "durée de la copie : $(( $(date +%s) - t0 )) s ($(svj counts.files) fichiers)"
check "GPT.INI de la stratégie arrivé sur le nœud 2" test -f "$SV2/Policies/$GPO/GPT.INI"
check "script copié à l'identique" cmp -s "$SV1/scripts/logon.cmd" "$SV2/scripts/logon.cmd"
expect_eq "plus aucune stratégie sans dossier" 0 "$(svj check.missingFolders.len)"
expect_eq "droits NT recalculés et conformes (sysvolcheck)" true "$(svj check.acl.ok)"
check "attribut security.NTACL posé sur le dossier de la stratégie" sh -c "getfattr -n security.NTACL '$SV2/Policies/$GPO' >/dev/null 2>&1"
check_fail "copie de travail retirée" test -e "$T/n2/state/samba/state/sysvol-pull/staging"
check "copie précédente gardée hors du partage" test -d "$T/n2/state/samba/state/sysvol-pull/prev"
expect_eq "compte de la jonction utilisé" adm-mig "$(svj account)"
printf 'modifié sur le mauvais contrôleur\r\n' > "$SV2/scripts/logon.cmd"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"pull","server":"10.77.7.50"}' "$MIGPW"
expect_grep "fichier modifié sur le nœud 2 : copie refusée" '^ko sysvol 1 fichier\(s\) de SYSVOL modifié' <(res n2)
expect_eq "fichier en cause publié" '"scripts/logon.cmd"' "$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["localChanges"][0]))' "$T/n2/run/samba-sysvol.json")"
expect_grep "rien écrasé sans forcer" 'mauvais contrôleur' "$SV2/scripts/logon.cmd"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"pull","server":"10.77.7.50","force":true}' "$MIGPW"
expect_grep "copie forcée" '^ok sysvol SYSVOL copié' <(res n2)
check "fichier remis à la version de la source" cmp -s "$SV1/scripts/logon.cmd" "$SV2/scripts/logon.cmd"
rm -f "$SV1/scripts/logon.cmd"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"pull","server":"10.77.7.50"}' "$MIGPW"
expect_eq "fichier retiré à la source : retiré du nœud 2" 1 "$(svj counts.removed)"
check_fail "logon.cmd retiré du nœud 2" test -e "$SV2/scripts/logon.cmd"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"restore"}'
expect_grep "retour arrière" '^ok sysvol Copie précédente de SYSVOL remise' <(res n2)
check "retour arrière : logon.cmd revenu" test -f "$SV2/scripts/logon.cmd"
check_fail "dépôt (mot de passe) effacé" test -e "$T/n2/gen/samba-in"

echo "== SYSVOL automatique (B3b) : le nœud 2 reproduit l'émulateur PDC (DC1) avec son compte machine, sans aucun secret"
sva() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get(sys.argv[2]))' "$T/$1/run/samba-sysvol-auto.json" "$2"; }
rm -rf "$T/n2/gen/samba-in"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "entretien du nœud 2 : SYSVOL copié depuis l'émulateur PDC" "copied DC1" "$(sva n2 state) $(sva n2 source)"
check_fail "…miroir exact : logon.cmd, retiré à la source, retiré ici" test -e "$SV2/scripts/logon.cmd"
check "…stratégie présente" test -f "$SV2/Policies/$GPO/GPT.INI"
check_fail "…aucun mot de passe déposé" test -e "$T/n2/gen/samba-in/admin.pw"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "second passage : liste distante inchangée, rien téléchargé" uptodate "$(sva n2 state)"
printf 'net use X: \\\\srv\\partage\r\n' > "$SV1/scripts/lecteurs.cmd"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "fichier ajouté à la source : copié au passage suivant" copied "$(sva n2 state)"
check "…lecteurs.cmd identique" cmp -s "$SV1/scripts/lecteurs.cmd" "$SV2/scripts/lecteurs.cmd"
expect_eq "…droits NT recalculés (sysvolcheck)" True "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["check"]["acl"]["ok"])' "$T/n2/run/samba-sysvol-auto.json")"
on n1 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "nœud 1 (émulateur PDC) : source, ne copie rien" source "$(sva n1 state)"
printf 'modifié ici par erreur\r\n' > "$SV2/scripts/lecteurs.cmd"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "fichier changé sur le nœud 2 : synchronisation suspendue (conflit)" conflict "$(sva n2 state)"
expect_grep "…rien écrasé" 'par erreur' "$SV2/scripts/lecteurs.cmd"
expect_grep "…le fichier en cause est publié" 'scripts/lecteurs.cmd' "$T/n2/run/samba-sysvol-auto.json"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"auto-force"}'
expect_grep "« forcer » depuis la console (sans mot de passe) : synchronisé" '^ok sysvol SYSVOL synchronisé depuis DC1' <(res n2)
check "…version de la source rétablie" cmp -s "$SV1/scripts/lecteurs.cmd" "$SV2/scripts/lecteurs.cmd"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"auto-off"}'; expect_grep "arrêt de la synchronisation automatique" '^ok sysvol Synchronisation automatique de SYSVOL arrêtée' <(res n2)
printf 'echo 2\r\n' > "$SV1/scripts/lecteurs.cmd"; on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "arrêtée : rien n'est copié" disabled "$(sva n2 state)"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"auto-on"}'; on n2 "$SMB_CMD" maintain >/dev/null 2>&1
check "remise en marche : la modification de la source arrive" cmp -s "$SV1/scripts/lecteurs.cmd" "$SV2/scripts/lecteurs.cmd"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"auto-ttt"}'; expect_grep "mode inconnu refusé" '^ko sysvol .*invalide' <(res n2)
# santé du nœud (alertes du leader) : ddibuntu-health relit les VRAIS états publiés par ddibuntu-samba
HR="$T/hroot"; mkdir -p "$HR/run"; ln -sfn "$T/n2/run" "$HR/run/ddibuntu"
on n2 "$SMB_CMD" status >/dev/null 2>&1
HS="$(env DDI_ROOT="$HR" DDI_TEST=1 DDI_SYSTEMCTL=/bin/true DDI_PGBIN=/nonexistent bash "$RFS/usr/local/sbin/ddibuntu-health" show 2>/dev/null)"
expect_eq "santé du nœud 2 : résumé du contrôleur (nom, actif, pairs, réplication saine, SYSVOL à jour)" '["dc2", true, 2, 0, true, "uptodate"]' "$(printf '%s' "$HS" | python3 -c 'import json,sys; s=json.load(sys.stdin)["samba"]; r=s["replication"]; print(json.dumps([s["dc"].lower(), s["active"], s["peers"], r["failing"], r["partitions"] > 0, s["sysvol"]["state"]]))' 2>&1)"
expect_eq "…heure signée en place (bloc, socket)" '[true, true]' "$(printf '%s' "$HS" | python3 -c 'import json,sys; n=json.load(sys.stdin)["samba"]["ntp"]; print(json.dumps([n["configured"], n["signd"]]))' 2>&1)"

echo "== contrôleur disparu (B2.2) : DC3 joint puis jamais démarré, retiré de l'annuaire depuis le nœud 2"
ip addr add 10.77.7.52/32 dev lo 2>/dev/null || true
KRB5_CONFIG="$T/n1/state/samba/etc/krb5.conf" SAM domain join "$REALM" DC --server="$A1" -U Administrator --password="$PW" --targetdir="$T/n3" \
  --option="netbios name = DC3" --option="interfaces = 10.77.7.52" --option="bind interfaces only = yes" --option="ad dc functional level = 2016" \
  --option="pid directory = $T/n3" --dns-backend=SAMBA_INTERNAL > "$T/dc3-join.log" 2>&1 || note "jonction de DC3 : $(tail -n 2 "$T/dc3-join.log" | tr '\n' ' ')"
ip addr del 10.77.7.52/32 dev lo 2>/dev/null || true
dcs2() { on n2 "$SMB_CMD" status >/dev/null 2>&1; st n2 directory.dcs; }
for _ in $(seq 1 60); do dcs2 | grep -q DC3 && break; sleep 2; done
expect_grep "DC3 connu du nœud 2 (répliqué)" 'DC3' <(dcs2)
RD() { rm -rf "$T/n2/gen/samba-in"; mkdir -p "$T/n2/gen/samba-in"; printf '%s' "$1" > "$T/n2/gen/samba-in/removedc.json"; request n2 removedc; }
RD '{"name":"DC2"}'; expect_grep "retrait de ce contrôleur lui-même refusé" '^ko removedc .*lui-même' <(res n2)
RD '{"name":"DC1"}'; expect_grep "contrôleur qui détient des rôles : refusé" '^ko removedc .*détient encore des rôles' <(res n2)
RD '{"name":"DC9"}'; expect_grep "nom inconnu de l'annuaire : refusé" "^ko removedc .*n'est pas un contrôleur" <(res n2)
RD '{"name":"DC3;id"}'; expect_grep "nom piégé : refusé" '^ko removedc .*invalide' <(res n2)
RD '{"name":"DC3","x":1}'; expect_grep "champ inattendu : refusé" '^ko removedc .*invalide' <(res n2)
RD '{"name":"DC3"}'
expect_grep "DC3 retiré, dbcheck lancé" "^ok removedc Contrôleur DC3 retiré de l.annuaire ; dbcheck" <(res n2)
expect_grep "dbcheck : aucune erreur restante" ', 0 restante\(s\)' <(res n2)
expect_nogrep "DC3 absent de l'annuaire du nœud 2" 'DC3' <(dcs2)
# un enregistrement DNS d'AD supprimé reste « tombstoned » jusqu'au nettoyage : aucun enregistrement VIVANT ne doit rester
expect_eq "enregistrement DNS de dc3 retiré (aucun vivant)" 0 "$(ldbsearch -H "$T/n2/state/samba/private/sam.ldb" --cross-ncs -b "DC=DomainDnsZones,DC=lab2,DC=example,DC=test" '(&(name=dc3)(!(dNSTombstoned=TRUE)))' dn 2>/dev/null | grep -c '^dn:')"
for _ in $(seq 1 60); do on n1 "$SMB_CMD" status >/dev/null 2>&1; st n1 directory.dcs | grep -q DC3 || break; sleep 2; done
expect_nogrep "retrait répliqué vers le nœud 1" 'DC3' <(st n1 directory.dcs)

echo "== rôles FSMO vers le nœud 2"
rm -rf "$T/n2/gen/samba-in"; mkdir -p "$T/n2/gen/samba-in"; printf '%s' "mauvais-$PW" > "$T/n2/gen/samba-in/admin.pw"; request n2 fsmo
expect_grep "mauvais mot de passe : transfert refusé" '^ko fsmo' <(res n2)
mkdir -p "$T/n2/gen/samba-in"; printf '%s' "$MIGPW" > "$T/n2/gen/samba-in/admin.pw"; request n2 fsmo
expect_grep "transfert des rôles" '^ok fsmo Rôles FSMO transférés vers dc2' <(res n2)
expect_eq "sept rôles sur DC2" 7 "$(python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["directory"]["fsmo"]; print(sum(1 for v in f.values() if v=="DC2"))' "$T/n2/run/samba-status.json")"
# B3b : l'émulateur PDC est maintenant DC2 (Ipnoria) : le sens s'inverse tout seul, le nœud 1 reproduit le nœud 2
printf 'echo apres-roles\r\n' > "$SV2/scripts/apres-roles.cmd"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1; expect_eq "nœud 2, nouvel émulateur PDC : source" source "$(sva n2 state)"
on n1 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "nœud 1 : copie depuis DC2 (sens inversé avec les rôles)" "copied DC2" "$(sva n1 state) $(sva n1 source)"
check "…le script créé sur le nouvel émulateur PDC est arrivé sur le nœud 1" cmp -s "$SV2/scripts/apres-roles.cmd" "$SV1/scripts/apres-roles.cmd"
rm -rf "$T/n2/gen/samba-in"; SVP '{"mode":"pull","server":"10.77.7.50"}' "$MIGPW"
expect_grep "émulateur PDC sur le nœud 2 : copie depuis le nœud 1 refusée" "^ko sysvol .*émulateur PDC" <(res n2)

echo "== désinstallation du nœud 1 (rétrogradation)"
mkdir -p "$T/n1/gen/samba-in"; printf '{"realm":"lab2.example.test"}' > "$T/n1/gen/samba-in/confirm.json"; request n1 uninstall
expect_grep "sans mot de passe : refus (d'autres contrôleurs existent)" "^ko uninstall .*mot de passe du compte d'administration du domaine" <(res n1)
mkdir -p "$T/n1/gen/samba-in"; printf '{"realm":"lab2.example.test"}' > "$T/n1/gen/samba-in/confirm.json"; printf '%s' "$PW" > "$T/n1/gen/samba-in/admin.pw"; request n1 uninstall
expect_grep "nœud 1 rétrogradé puis supprimé" "^ok uninstall Contrôleur rétrogradé" <(res n1)
check_fail "nœud 1 : bloc de chrony retiré (plus d'heure signée sans contrôleur)" test -e "$T/n1/chrony/ipnoria-samba.conf"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "l'annuaire du nœud 2 ne connaît plus que DC2" '["DC2"]' "$(st n2 directory.dcs)"
expect_nogrep "/etc/hosts : dc1 retiré" "dc1\.$REALM" /etc/hosts
expect_grep "/etc/hosts : dc2 toujours présent" "^$A2	dc2\.$REALM" /etc/hosts
for _ in $(seq 1 40); do ldapsearch -H "ldaps://$A2" -x -b "" -s base >/dev/null 2>&1 && break; sleep 1; done   # l'entretien a pu redémarrer le contrôleur (KDC retiré)
if ! ldapsearch -H "ldaps://$A2" -x -b "" -s base >/dev/null 2>&1; then on n2 "$SMB_CMD" status >/dev/null 2>&1; note "diagnostic : actif=$(st n2 active) adresse=$(st n2 addressUp) ldaps=$(st n2 listening.ldaps) appels=$(tr '\n' ' ' < "$T/n2/state/fake-systemd/calls" | tail -c 200)"; fi
check "le domaine répond toujours sur le nœud 2" ldapsearch -H "ldaps://$A2" -x -D "Administrator@$REALM" -w "$PW" -b "" -s base defaultNamingContext

echo "== désinstallation du dernier contrôleur"
mkdir -p "$T/n2/gen/samba-in"; printf '{"realm":"lab2.example.test"}' > "$T/n2/gen/samba-in/confirm.json"; request n2 uninstall
expect_grep "dernier contrôleur supprimé" "^ok uninstall Contrôleur supprimé" <(res n2)
check_fail "nœud 2 : bloc de chrony retiré" test -e "$T/n2/chrony/ipnoria-samba.conf"
expect_nogrep "/etc/hosts : bloc géré retiré" '^# BEGIN ipnoria-samba' /etc/hosts
if grep -rqF -e "$PW" -e "$MIGPW" "$T"/n1/run "$T"/n2/run "$T"/n1/gen "$T"/n2/gen "$T"/n1/log "$T"/n2/log "$T"/n1/state/samba-removed/*/etc "$T"/n2/state/samba-removed/*/etc /etc/hosts 2>/dev/null; then
  ko "aucun mot de passe dans l'état, les dépôts, les journaux, la configuration ni /etc/hosts"
else ok "aucun mot de passe dans l'état, les dépôts, les journaux, la configuration ni /etc/hosts"; fi
finish
