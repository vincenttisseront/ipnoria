#!/usr/bin/env bash
# b50-samba-roles-live.sh — rôles FSMO qui suivent le maître du cluster (B3c) : deux « nœuds » simulés sur la même machine, avec un VRAI Samba chacun et un résolveur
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
  : > "$D/cluster.conf"; printf '#!/bin/bash\ncat "$(dirname "$0")/role" 2>/dev/null || echo leader\n' > "$D/cluster-cmd"; chmod +x "$D/cluster-cmd"
  printf 'options {\n  listen-on { !%s; !%s; any; };\n};\n' "$A1" "$A2" > "$D/named.conf.options"
}
mknode n1; mknode n2
on() {   # $1 = nœud, puis la commande, avec l'environnement de ce nœud
  local n="$1" D="$T/$1"; shift
  env DDI_LIBDIR="$RFS/usr/local/lib/ddibuntu" DDI_GENERATED_DIR="$D/gen" DDI_RUN_DIR="$D/run" DDI_STATE_DIR="$D/state" DDI_SAMBA_RUNDIR="$D/srun" \
    DDI_SAMBA_LOGDIR="$D/log" DDI_SAMBA_SYSTEMCTL="$D/bin/systemctl" DDI_FW_BIN="$D/bin/fw" DDI_SAMBA_BIND_OPTS="$D/named.conf.options" DDI_SAMBA_IFACE=lo \
    DDI_CLUSTER_CONF="$D/cluster.conf" DDI_SAMBA_LOCK="$D/lock" DDI_ARPING=/nonexistent DDI_SAMBA_PYTHON="$PY" DDI_CONF_FILE="$D/ddibuntu.conf" \
    DDI_SAMBA_READY_WAIT=90 DDI_SAMBA_HELPER_ROOTS="$D" SMB_CMD="$SMB_CMD" \
    DDI_SAMBA_TEST_WINBIND_DIR="$([[ "$n" = n2 ]] && printf '%s' "$D/srun/winbindd")" DDI_CHRONYD=/bin/true DDI_CHRONY_CONFD="$D/chrony" \
    DDI_CLUSTER_CMD="$D/cluster-cmd" DDI_SAMBA_ROLES_SETTLE="${ROLES_SETTLE:-0}" DDI_SAMBA_ROLES_GRACE="${ROLES_GRACE:-0}" "$@"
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

echo "== rôles qui suivent le maître (B3c)"
FS() { st "$1" "directory.fsmo.$2"; }
role() { printf '%s\n' "$2" > "$T/$1/role"; }
RQ() {   # $1 = nœud, $2 = mode
  rm -rf "$T/$1/gen/samba-in"; mkdir -p "$T/$1/gen/samba-in"; printf '{"mode":"%s"}' "$2" > "$T/$1/gen/samba-in/sysvol.json"; request "$1" sysvol
}
rs() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get(sys.argv[2]))' "$T/$1/run/samba-roles.json" "$2"; }
nroles() { on "$1" "$SMB_CMD" status >/dev/null 2>&1; python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["directory"]["fsmo"]; print(sum(1 for v in f.values() if v==sys.argv[2]))' "$T/$1/run/samba-status.json" "$2"; }
SV1="$T/n1/state/samba/state/sysvol/$REALM"; SV2="$T/n2/state/samba/state/sysvol/$REALM"
role n1 replica; role n2 leader
SAM gpo create "GPO-Essai-Roles" -H "ldap://$A1" -s "$T/n1/state/samba/etc/smb.conf" -U Administrator --password="$PW" > "$T/gpo-create.log" 2>&1 || note "gpo create : $(tail -n 3 "$T/gpo-create.log" | tr '\n' ' ')"
for _ in $(seq 1 60); do [[ "$(ldbsearch -H "$T/n2/state/samba/private/sam.ldb" '(displayName=GPO-Essai-Roles)' dn 2>/dev/null | grep -c '^dn:')" = 1 ]] && break; sleep 1; done
mkdir -p "$SV1/scripts"; printf 'echo version 1\r\n' > "$SV1/scripts/roles.cmd"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
check "SYSVOL du nœud 2 : copie du nœud 1 (détenteur)" cmp -s "$SV1/scripts/roles.cmd" "$SV2/scripts/roles.cmd"
expect_eq "détenteur de l'émulateur PDC au départ : DC1" DC1 "$(FS n2 pdc)"

echo "== suivi arrêté par défaut : rien ne bouge"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "état : arrêté" disabled "$(rs n2 state)"; expect_eq "…aucun rôle repris" DC1 "$(FS n2 pdc)"

echo "== nœud non maître (réplica) : suivi en marche, rien à reprendre"
RQ n1 roles-on; expect_grep "réplica : pas maître" '^ok sysvol Ce nœud n.est pas le maître' <(res n1)
expect_eq "…aucun rôle pris par DC1 en tant que réplica (il les détient déjà)" 7 "$(nroles n1 DC1)"
RQ n1 roles-off

echo "== maître avec SYSVOL en conflit : rôles NON déplacés"
printf 'echo version 2 de la source\r\n' > "$SV1/scripts/roles.cmd"
printf 'echo modifié sur le réplica\r\n' > "$SV2/scripts/roles.cmd"
RQ n2 roles-on
expect_grep "refus : SYSVOL non synchronisé" '^ko sysvol Rôles : SYSVOL non synchronisé' <(res n2)
expect_eq "…les rôles sont restés sur DC1" 7 "$(nroles n2 DC1)"
check "…le fichier modifié localement n'a pas été écrasé" grep -q 'modifié sur le réplica' "$SV2/scripts/roles.cmd"
expect_eq "état publié : blocked" blocked "$(rs n2 state)"

echo "== conflit résolu, puis reprise des sept rôles avec dernière copie de SYSVOL"
RQ n2 auto-force; expect_grep "version de la source rétablie" '^ok sysvol' <(res n2)
printf 'echo édité juste avant\r\n' > "$SV1/scripts/dernier.cmd"
RQ n2 roles-now
expect_grep "rôles repris" '^ok sysvol Rôles repris par ce contrôleur' <(res n2)
expect_eq "sept rôles sur DC2" 7 "$(nroles n2 DC2)"
check "…le fichier édité sur l'ancien détenteur juste avant est arrivé (rien de perdu)" cmp -s "$SV1/scripts/dernier.cmd" "$SV2/scripts/dernier.cmd"
expect_eq "…rôles repris listés" 7 "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["moved"]))' "$T/n2/run/samba-roles.json")"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1; expect_eq "entretien suivant : tout est ici" held "$(rs n2 state)"
printf 'echo édité sur le nouveau détenteur\r\n' > "$SV2/scripts/apres.cmd"
on n1 "$SMB_CMD" maintain >/dev/null 2>&1
check "sens inversé : le nœud 1 reproduit le nœud 2" cmp -s "$SV2/scripts/apres.cmd" "$SV1/scripts/apres.cmd"

echo "== bascule du cluster : le nœud 1 devient maître et reprend les rôles (détenteur vivant)"
role n1 leader; role n2 replica
printf 'echo dernière édition sur DC2\r\n' > "$SV2/scripts/derniere2.cmd"
RQ n1 roles-on
expect_grep "…reprise" '^ok sysvol Rôles repris par ce contrôleur' <(res n1)
expect_eq "sept rôles de nouveau sur DC1" 7 "$(nroles n1 DC1)"
check "…l'édition faite sur l'ancien détenteur est arrivée avant le transfert" cmp -s "$SV2/scripts/derniere2.cmd" "$SV1/scripts/derniere2.cmd"
RQ n2 roles-on; expect_eq "ancien maître (réplica) : suivi en marche, rien à faire" replica "$(rs n2 state)"

echo "== deux stratégies de plus pour le scénario du conflit (créées sur le détenteur actuel)"
mkgpo() { SAM gpo create "$1" -H "ldap://$A1" -s "$T/n1/state/samba/etc/smb.conf" -U Administrator --password="$PW" 2>&1 | grep -o '{[0-9A-F-]*}' | head -n 1; }
GA="$(mkgpo GPO-A)"; GB="$(mkgpo GPO-B)"
for _ in $(seq 1 60); do [[ "$(ldbsearch -H "$T/n2/state/samba/private/sam.ldb" '(|(displayName=GPO-A)(displayName=GPO-B))' dn 2>/dev/null | grep -c '^dn:')" = 2 ]] && break; sleep 1; done
mkdir -p "$SV1/Policies/$GA/Machine" "$SV1/Policies/$GB/Machine"
printf 'A origine\r\n' > "$SV1/Policies/$GA/Machine/extra.txt"; printf 'B origine\r\n' > "$SV1/Policies/$GB/Machine/extra.txt"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
check "les deux stratégies sont copiées sur le nœud 2" cmp -s "$SV1/Policies/$GB/Machine/extra.txt" "$SV2/Policies/$GB/Machine/extra.txt"

echo "== détenteur muet : seul l'émulateur PDC est saisi, après le délai de grâce"
role n2 leader; role n1 replica
RQ n2 roles-off; rm -f "$T/n2/state/samba/state/roles.json"
on n1 "$T/n1/bin/systemctl" disable --now ddibuntu-samba.service >/dev/null 2>&1   # le contrôleur du nœud 1 s'arrête (détenteur muet)
export ROLES_GRACE=100000
RQ n2 roles-on 2>/dev/null; true
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "délai de grâce non écoulé : état holder_down" holder_down "$(rs n2 state)"
expect_eq "…rien saisi" DC1 "$(FS n2 pdc)"
expect_eq "…sept rôles en attente" 7 "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["waiting"]))' "$T/n2/run/samba-roles.json")"
export ROLES_GRACE=0
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "grâce écoulée : l'émulateur PDC est à DC2" DC2 "$(FS n2 pdc)"
expect_eq "…les autres rôles restent à DC1 (décision humaine)" DC1 "$(FS n2 rid)"
expect_eq "…état holder_down avec six rôles en attente" 6 "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["waiting"]))' "$T/n2/run/samba-roles.json")"
expect_eq "…l'émulateur PDC saisi est noté" '["pdc"]' "$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["seized"]))' "$T/n2/run/samba-roles.json")"
on n2 "$SMB_CMD" maintain >/dev/null 2>&1
expect_eq "…le nœud 2 est maintenant la source de SYSVOL" source "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("state"))' "$T/n2/run/samba-sysvol-auto.json")"

echo "== retour de l'ancien détenteur avec des éditions non copiées : conflit nommé par stratégie"
RS() { rm -rf "$T/$1/gen/samba-in"; mkdir -p "$T/$1/gen/samba-in"; printf '%s' "$2" > "$T/$1/gen/samba-in/sysvol.json"; [[ -n "${3:-}" ]] && printf '%s' "$3" > "$T/$1/gen/samba-in/admin.pw"; request "$1" sysvol; }
jq_() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2"; }
printf 'A édité sur le nouveau détenteur\r\n' > "$SV2/Policies/$GA/Machine/extra.txt"
printf 'A version locale\r\n' > "$SV1/Policies/$GA/Machine/extra.txt"; printf 'B version locale\r\n' > "$SV1/Policies/$GB/Machine/extra.txt"
printf 'echo local\r\n' > "$SV1/scripts/local.cmd"
on n1 "$SMB_CMD" start >/dev/null 2>&1
for _ in $(seq 1 60); do on n1 "$SMB_CMD" maintain >/dev/null 2>&1; [[ "$(FS n1 pdc)" = DC2 ]] && break; sleep 2; done
expect_eq "l'ancien détenteur voit que l'émulateur PDC est à DC2" DC2 "$(FS n1 pdc)"
AUTO="$T/n1/run/samba-sysvol-auto.json"
expect_eq "synchronisation suspendue : conflit" conflict "$(jq_ "$AUTO" 'd["state"]')"
expect_eq "…les deux stratégies sont nommées" "GPO-A,GPO-B" "$(jq_ "$AUTO" '",".join(x["name"] for x in d["policies"])')"
expect_eq "…un fichier hors stratégie est compté à part" 1 "$(jq_ "$AUTO" 'd["other"]')"
expect_grep "…le message nomme les stratégies" 'GPO-A, GPO-B' <(jq_ "$AUTO" 'd["message"]')
check "…rien n'a été écrasé" grep -q 'A version locale' "$SV1/Policies/$GA/Machine/extra.txt"

echo "== demandes de résolution piégées"
RS n1 '{"mode":"resolve","both":["pas-un-identifiant"]}' "$PW"; expect_grep "identifiant invalide refusé" '^ko sysvol' <(res n1)
RS n1 '{"mode":"resolve","both":["{31B2F340-016D-11D2-945F-00C04FB984F9}"]}' "$PW"; expect_grep "stratégie qui n'est pas en conflit refusée" "^ko sysvol.*pas en conflit" <(res n1)
RS n1 '{"mode":"resolve","both":[],"extra":1}' ""; expect_grep "champ inattendu refusé" '^ko sysvol' <(res n1)
RS n1 "{\"mode\":\"resolve\",\"both\":[\"$GA\"]}" ""; expect_grep "« garder les deux » sans mot de passe refusé" '^ko sysvol.*mot de passe' <(res n1)
check "…toujours rien d'écrasé" grep -q 'A version locale' "$SV1/Policies/$GA/Machine/extra.txt"

echo "== résolution : la source s'applique, la version d'ici est gardée ; mauvais mot de passe pour « garder les deux »"
RS n1 "{\"mode\":\"resolve\",\"both\":[\"$GA\"]}" "mauvais-$PW"
expect_grep "restauration refusée, dite clairement" '^ko sysvol.*Échec de la restauration de : GPO-A' <(res n1)
check "la version de la source s'applique (A)" cmp -s "$SV2/Policies/$GA/Machine/extra.txt" "$SV1/Policies/$GA/Machine/extra.txt"
check "…et B revient à la source" cmp -s "$SV2/Policies/$GB/Machine/extra.txt" "$SV1/Policies/$GB/Machine/extra.txt"
check_fail "…le script posé ici n'existe plus" test -e "$SV1/scripts/local.cmd"
QD="$T/n1/state/samba/state/sysvol-pull/sysvol-quarantine"; QID="$(ls "$QD" | head -n 1)"
check "quarantaine : version locale de A gardée" grep -q 'A version locale' "$QD/$QID/files/Policies/$GA/Machine/extra.txt"
check "quarantaine : version locale de B gardée" grep -q 'B version locale' "$QD/$QID/files/Policies/$GB/Machine/extra.txt"
check "quarantaine : script gardé" grep -q 'echo local' "$QD/$QID/files/scripts/local.cmd"
expect_eq "quarantaine publiée, restauration pas encore faite" False "$(jq_ "$T/n1/run/samba-sysvol-quarantine.json" 'd["entries"][0]["gpos"][0]["restored"]')"
expect_eq "…la synchronisation reprend" 0 "$(on n1 "$SMB_CMD" maintain >/dev/null 2>&1; [[ "$(jq_ "$AUTO" 'd["state"]')" = conflict ]] && echo 1 || echo 0)"
RS n1 "{\"mode\":\"resolve\",\"both\":[]}" ""; expect_grep "plus rien à résoudre" '^ko sysvol.*rien à résoudre' <(res n1)

echo "== restauration depuis la quarantaine comme nouvelle stratégie (compte demandé au moment, puis oublié)"
RS n1 "{\"mode\":\"gpo-restore\",\"id\":\"$QID\",\"guid\":\"$GA\"}" "mauvais-$PW"; expect_grep "mauvais mot de passe refusé" '^ko sysvol' <(res n1)
RS n1 "{\"mode\":\"gpo-restore\",\"id\":\"../x\",\"guid\":\"$GA\"}" "$PW"; expect_grep "identifiant de quarantaine piégé refusé" '^ko sysvol' <(res n1)
RS n1 "{\"mode\":\"gpo-restore\",\"id\":\"$QID\",\"guid\":\"{31B2F340-016D-11D2-945F-00C04FB984F9}\"}" "$PW"; expect_grep "stratégie absente de la quarantaine refusée" '^ko sysvol' <(res n1)
RS n1 "{\"mode\":\"gpo-restore\",\"id\":\"$QID\",\"guid\":\"$GA\"}" "$PW"; expect_grep "restaurée" '^ok sysvol Stratégie restaurée comme nouvelle stratégie' <(res n1)
NEWG="$(SAM gpo listall -H "ldap://$A2" -s "$T/n2/state/samba/etc/smb.conf" -U Administrator --password="$PW" 2>&1 | awk '/^GPO +:/ {g=$3} /display name +: GPO-A \(récupérée/ {print g}')"
check "…la nouvelle stratégie existe sur le détenteur de l'émulateur PDC" test -n "$NEWG"
check "…elle porte la version locale de A" grep -q 'A version locale' "$SV2/Policies/$NEWG/Machine/extra.txt"
check "…et l'originale garde la version du nouveau détenteur" grep -q 'A édité sur le nouveau détenteur' "$SV2/Policies/$GA/Machine/extra.txt"
on n1 "$SMB_CMD" maintain >/dev/null 2>&1
check "…la nouvelle stratégie arrive sur l'ancien détenteur" grep -q 'A version locale' "$SV1/Policies/$NEWG/Machine/extra.txt"
expect_eq "…synchronisation à jour (plus de conflit)" copied,uptodate "$(jq_ "$AUTO" 'd["state"]' | sed 's/^uptodate$/copied,uptodate/; s/^copied$/copied,uptodate/')"
expect_eq "quarantaine : restauration notée" True "$(jq_ "$T/n1/run/samba-sysvol-quarantine.json" 'd["entries"][0]["gpos"][0]["restored"]')"

echo "== aucun secret"
if grep -rqF -e "$PW" -e "$MIGPW" "$T"/n1/run "$T"/n2/run "$T"/n1/gen "$T"/n2/gen "$T"/n1/log "$T"/n2/log "$T"/n1/state/samba/state "$T"/n2/state/samba/state 2>/dev/null; then ko "aucun mot de passe dans l'état, les dépôts ni les journaux"; else ok "aucun mot de passe dans l'état, les dépôts ni les journaux"; fi
finish
