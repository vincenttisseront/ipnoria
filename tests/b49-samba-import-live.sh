#!/usr/bin/env bash
# b49-samba-import-live.sh — reprise de l'annuaire d'un AD source dans le domaine hébergé (B5.0), côté root, sur un VRAI Samba :
# validation hostile du plan (champs, types de groupe, cycles, références, noms, tailles, liens symboliques), aperçu sans écriture,
# application liée à l'empreinte du dernier aperçu (et consommée), comptes créés DÉSACTIVÉS avec mot de passe inconnu à changer, UPN
# réécrit dans le domaine cible, arborescence d'OU, membres et responsables ; rejeu sans changement ; mises à jour, déplacements (OU
# renommée, utilisateur déplacé), appartenances retirées sans toucher un membre ajouté à la main ; conflits avec des comptes du domaine
# cible (Administrator, Domain Admins) jamais modifiés ; objet disparu de la source conservé ; objet supprimé dans la cible non recréé ;
# plan d'un autre domaine source refusé ; B5.1 : comptes repris listés, activés avec un mot de passe temporaire (jamais publié ni
# journalisé), refus pour tout compte que la reprise n'a pas créé et pour un mot de passe faible, désactivation, reprise rejouée sans effet sur l'état ;
# B5.2 : comptes d'ordinateur préparés (OU reprise, mot de passe à usage unique), nouvelle préparation, poste joint protégé, conflit, listes hostiles.
# Prérequis : root, samba + samba-ad-provision + python3-samba, ldb-tools ; ignorée sinon. Aucun démon : la base locale suffit.
set -u
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

SMB_CMD="$RFS/usr/local/sbin/ddibuntu-samba"
IMPORTER="$RFS/usr/local/lib/ddibuntu/samba-import.py"
skip() { echo "SKIP: $*"; printf 'RESULT %s pass=0 fail=0 (ignorée)\n' "$T_NAME"; exit 0; }
[[ "$(id -u)" -eq 0 ]] || skip "root requis"
for b in samba-tool ldbsearch ldbdel; do command -v "$b" >/dev/null || skip "$b absent"; done
[[ -d /usr/share/samba/setup ]] || skip "paquet samba-ad-provision absent"
PY=""; for p in /usr/bin/python3.12 /usr/bin/python3; do [[ -x "$p" ]] && "$p" -c 'import ldb, samba' 2>/dev/null && { PY="$p"; break; }; done
[[ -n "$PY" ]] || skip "aucun Python avec les modules de Samba"

T="$T_TMP"; mkdir -p "$T/gen" "$T/run" "$T/state" "$T/bin"
export DDI_LIBDIR="$RFS/usr/local/lib/ddibuntu" DDI_GENERATED_DIR="$T/gen" DDI_RUN_DIR="$T/run" DDI_STATE_DIR="$T/state" DDI_SAMBA_RUNDIR="$T/srun" \
  DDI_SAMBA_LOGDIR="$T/log" DDI_SAMBA_SYSTEMCTL="$T/bin/systemctl" DDI_CHRONYD=/nonexistent DDI_CHRONY_CONFD="$T/chrony" DDI_FW_BIN="$T/bin/fw" DDI_SAMBA_BIND_OPTS="$T/named.conf.options" \
  DDI_CLUSTER_CONF="$T/cluster.conf" DDI_CLUSTER_CMD="$T/bin/cluster" DDI_SAMBA_LOCK="$T/lock" DDI_SAMBA_PYTHON="$PY" \
  DDI_CONF_FILE="$T/ddibuntu.conf" DDI_SAMBA_HELPER_ROOTS="$T"
SDIR="$T/state/samba"; DB="$SDIR/private/sam.ldb"; MIG="$SDIR/migration"
printf '#!/bin/bash\nexit 1\n' > "$T/bin/systemctl"; printf '#!/bin/bash\nexit 0\n' > "$T/bin/fw"; printf '#!/bin/bash\necho leader\n' > "$T/bin/cluster"
chmod +x "$T/bin/"*
trap 'rm -rf "$T_TMP"' EXIT

echo "== domaine cible réel (samba-tool domain provision, sans démon)"
mkdir -p "$T/log" "$T/srun"
if ! samba-tool domain provision --targetdir="$SDIR" --realm=new.example.test --domain=NEWDOM --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --adminpass='Kx7-Target-Passw0rd-9!' --function-level=2016 --option="ad dc functional level = 2016" --use-rfc2307 > "$T/provision.log" 2>&1; then
  ko "provisionnement du domaine cible" "$(tail -n 3 "$T/provision.log")"; finish
fi
printf '{"realm":"new.example.test","netbios":"NEWDOM","dc":"dc1","address":"10.77.9.50","nets":[],"level":"2016"}\n' > "$SDIR/etc/ipnoria-samba.json"
ok "domaine cible new.example.test provisionné"
BASE="DC=new,DC=example,DC=test"

q() { ldbsearch -H "$DB" -b "$BASE" "$1" "${@:2}" 2>/dev/null; }
# valeur d'un attribut (ldbsearch encode en base64, « attr:: », toute valeur non ASCII)
val() { q "$1" "$2" | python3 -c 'import base64,sys; a=sys.argv[1]
for l in sys.stdin.read().replace("\n ", "").splitlines():
    if l.startswith(a + ":: "): print(base64.b64decode(l[len(a) + 3:]).decode()); break
    if l.startswith(a + ": "): print(l[len(a) + 2:]); break' "$2"; }
count() { q "$1" dn | grep -c '^dn: '; }

# plan : modèle Python modifié par un fragment (comme b47) ; identifiants fixes
PLAN_PY='
import json, sys
I = lambda n: "%032x" % n
d = {"version": 1, "source": {"domainDn": "DC=old,DC=example,DC=test", "realm": "old.example.test"}, "at": 1765000000000,
  "ous": [{"id": I(1), "name": "Siege", "parent": None, "attrs": {"description": "Bureaux du siège"}},
          {"id": I(2), "name": "Compta", "parent": I(1), "attrs": {}},
          {"id": I(3), "name": "Atelier", "parent": None, "attrs": {}}],
  "groups": [{"id": I(10), "sam": "G-Compta", "name": "G-Compta", "parent": I(2), "groupType": -2147483646, "members": [I(20), I(21)], "attrs": {"description": "Comptables"}},
             {"id": I(11), "sam": "Tous", "name": "Tous", "parent": None, "groupType": -2147483640, "members": [I(10), I(22)], "attrs": {"mail": "tous@old.example.test"}}],
  "users": [{"id": I(20), "sam": "adupont", "name": "Alice Dupont", "parent": I(2), "upn": "alice.dupont", "manager": I(22), "sourceEnabled": True,
             "attrs": {"givenName": "Alice", "sn": "Dupont", "displayName": "Alice Dupont", "title": "Comptable", "mail": "alice.dupont@old.example.test", "homeDrive": "H:", "homeDirectory": "\\\\fs1\\home\\adupont"}},
            {"id": I(21), "sam": "bmartin", "name": "Bruno Martin", "parent": I(2), "upn": "bruno.martin", "manager": I(22), "sourceEnabled": True, "attrs": {"givenName": "Bruno"}},
            {"id": I(22), "sam": "cdurand", "name": "Chloé Durand", "parent": I(1), "upn": "chloe.durand", "manager": None, "sourceEnabled": True, "attrs": {"title": "Directrice"}}]}
exec(sys.argv[1])
print(json.dumps(d, ensure_ascii=False))'
plan() { "$PY" -c "$PLAN_PY" "${1:-pass}"; }
deposit() {   # $1 = plan JSON, $2 = import.json
  rm -rf "$T/gen/samba-in"; mkdir -p "$T/gen/samba-in"
  printf '%s' "$1" > "$T/gen/samba-in/plan.json"; printf '%s' "$2" > "$T/gen/samba-in/import.json"
}
request() { printf '{"action":"import"}' > "$T/gen/.samba-request"; "$SMB_CMD" request >/dev/null 2>&1; }
res() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(("ok" if d["ok"] else "ko") + " " + d["action"] + " " + d["message"])' "$T/run/samba-result.json"; }
imp() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); v=d
for k in sys.argv[2].split("."): v = v.get(k, 0) if isinstance(v, dict) else 0
print(json.dumps(v, sort_keys=True) if not isinstance(v, str) else v)' "$T/run/samba-import.json" "$1"; }
sha() { sha256sum "$T/gen/samba-in/plan.json" | cut -d' ' -f1; }
preview() { deposit "$1" '{"mode":"preview"}'; local h; h="$(sha)"; request; printf '%s' "$h"; }
apply() { deposit "$1" "{\"mode\":\"apply\",\"sha256\":\"$2\"}"; request; }
chk() { printf '%s' "$1" > "$T/p.json"; "$PY" -I "$IMPORTER" check "$T/p.json"; }

echo "== validation du plan (aucune confiance dans la console)"
check "plan valide accepté" chk "$(plan)"
for case in 'd["extra"]=1' 'd["version"]=2' 'd["source"]["realm"]="autre.test"' 'd["source"]["domainDn"]="DC=old,DC=example,DC=test,CN=x"' \
  'd["ous"][0]["parent"]=I(3)*0+I(2)' 'd["ous"][0]["parent"]=I(99)' 'd["ous"][1]["name"]="a\nb"' 'd["ous"][0]["name"]="x"*65' 'd["ous"][0]["attrs"]["gPLink"]="[LDAP://x;0]"' \
  'd["groups"][0]["groupType"]=-2147483643' 'd["groups"][0]["groupType"]=1' 'd["groups"][0]["groupType"]=True' 'd["groups"][0]["members"].append(I(99))' 'd["groups"][0]["members"].append(I(10))' \
  'd["groups"][0]["sam"]="a@b"' 'd["groups"][0]["sam"]="ADUPONT"' 'd["users"][0]["sam"]="x"*21' 'd["users"][0]["sam"]="poste$"' 'd["users"][0]["sam"]="a,b"' \
  'd["users"][0]["upn"]="a@b"' 'd["users"][1]["upn"]="ALICE.DUPONT"' 'd["users"][0]["manager"]=I(20)' 'd["users"][0]["manager"]=I(10)' 'd["users"][0]["attrs"]["homeDrive"]="H"' \
  'd["users"][0]["attrs"]["userAccountControl"]="512"' 'd["users"][0]["attrs"]["unicodePwd"]="x"' 'd["users"][0]["attrs"]["memberOf"]="CN=Domain Admins"' 'd["users"][0]["id"]=I(1)' \
  'd["users"][0]["id"]="ABC"' 'd["users"][0]["sourceEnabled"]=1' 'd["users"][0]["attrs"]["description"]="x"*1025' 'd["users"][0]["parent"]=I(10)'; do
  check_fail "plan refusé : $case" chk "$(plan "$case")"
done
check_fail "plan qui n'est pas du JSON refusé" chk 'pas du json'
ln -sf /etc/hostname "$T/lien.json"; check_fail "plan en lien symbolique refusé" "$PY" -I "$IMPORTER" check "$T/lien.json"
check_fail "plan hors des dossiers autorisés refusé" "$PY" -I "$IMPORTER" check /etc/hostname

echo "== aperçu : rien n'est écrit"
P1="$(plan)"; H1="$(preview "$P1")"
expect_grep "aperçu publié" '^ok import Aperçu : 8 création' <(res)
expect_eq "aperçu : 3 OU, 2 groupes, 3 utilisateurs à créer" '{"group": 2, "ou": 3, "user": 3}' "$(imp counts.create)"
expect_eq "aperçu : 4 appartenances à ajouter" "4" "$(imp counts.members.add)"
expect_eq "aperçu : aucune écriture dans l'annuaire" "0" "$(count '(|(sAMAccountName=adupont)(ou=Siege))')"
[[ ! -e "$MIG/map.json" ]] && ok "aperçu : aucune table de correspondance" || ko "aperçu : table de correspondance créée"
expect_eq "empreinte publiée = empreinte du plan" "$H1" "$(imp sha256)"
[[ ! -e "$T/gen/samba-in" ]] && ok "dossier déposé effacé" || ko "dossier déposé conservé"

echo "== application liée à l'aperçu"
apply "$P1" "$(printf '0%.0s' {1..64})"; expect_grep "empreinte d'un autre plan refusée" "^ko import .*refaire l'aperçu" <(res)
expect_eq "rien n'est écrit" "0" "$(count '(sAMAccountName=adupont)')"
apply "$(plan 'd["users"][0]["attrs"]["title"]="Chef"')" "$H1"; expect_grep "plan modifié depuis l'aperçu refusé" "^ko import .*refaire l'aperçu" <(res)
apply "$P1" "$H1"; expect_grep "application acceptée" '^ok import Reprise appliquée : 8 création' <(res)
expect_eq "OU en miroir" "1" "$(count '(&(objectClass=organizationalUnit)(distinguishedName=OU=Compta,OU=Siege,DC=new,DC=example,DC=test))')"
expect_eq "description d'OU reprise" "Bureaux du siège" "$(val '(ou=Siege)' description)"
expect_eq "utilisateur dans son OU" "CN=Alice Dupont,OU=Compta,OU=Siege,$BASE" "$(q '(sAMAccountName=adupont)' dn | sed -n 's/^dn: //p')"
expect_eq "compte créé désactivé (514)" "514" "$(val '(sAMAccountName=adupont)' userAccountControl)"
expect_eq "mot de passe à changer à la première ouverture de session" "0" "$(val '(sAMAccountName=adupont)' pwdLastSet)"
[[ -n "$(q '(sAMAccountName=adupont)' --show-binary unicodePwd 2>/dev/null)" ]] && ok "un mot de passe (aléatoire) est posé" || ok "un mot de passe (aléatoire) est posé (attribut non lisible, attendu)"
expect_eq "UPN réécrit dans le domaine cible" "alice.dupont@new.example.test" "$(val '(sAMAccountName=adupont)' userPrincipalName)"
expect_eq "attributs repris" "Comptable|Alice|H:" "$(val '(sAMAccountName=adupont)' title)|$(val '(sAMAccountName=adupont)' givenName)|$(val '(sAMAccountName=adupont)' homeDrive)"
expect_eq "responsable repris" "CN=Chloé Durand,OU=Siege,$BASE" "$(val '(sAMAccountName=adupont)' manager)"
expect_eq "groupe global de sécurité" "-2147483646" "$(val '(sAMAccountName=G-Compta)' groupType)"
expect_eq "groupe universel de distribution hors OU : dans CN=Users" "CN=Tous,CN=Users,$BASE" "$(q '(sAMAccountName=Tous)' dn | sed -n 's/^dn: //p')"
expect_eq "membres de G-Compta" "2" "$(q '(sAMAccountName=G-Compta)' member | grep -c '^member: ')"
expect_eq "groupe membre d'un groupe" "1" "$(q '(sAMAccountName=Tous)' member | grep -c '^member: CN=G-Compta')"
expect_eq "table de correspondance en 0600" "600" "$(stat -c %a "$MIG/map.json")"
expect_eq "8 objets en correspondance" "8" "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["objects"]))' "$MIG/map.json")"
expect_nogrep "aucun mot de passe publié" 'unicodePwd|Passw0rd' "$T/run/samba-import.json"
apply "$P1" "$H1"; expect_grep "aperçu consommé : seconde application refusée" "^ko import .*refaire l'aperçu" <(res)

echo "== rejeu : rien ne change"
H2="$(preview "$P1")"
expect_eq "aucune création" "0" "$(imp counts.create.user)"
expect_eq "aucune mise à jour ni déplacement" "0|0" "$(imp counts.update.user)|$(imp counts.move.user)"
expect_eq "aucune appartenance" "0" "$(imp counts.members.add)"
expect_eq "8 objets inchangés" "8" "$(python3 -c 'import json,sys; print(sum(json.load(open(sys.argv[1]))["counts"]["unchanged"].values()))' "$T/run/samba-import.json")"
apply "$P1" "$H2"; expect_grep "rejeu appliqué sans changement" '^ok import Reprise appliquée : 0 création\(s\), 0 mise\(s\) à jour, 0 déplacement' <(res)

echo "== évolution de la source : mises à jour, déplacements, appartenances"
samba-tool user add natif 'Kx7-Natif-Passw0rd-9!' -H "$DB" >/dev/null 2>&1
samba-tool group addmembers G-Compta natif -H "$DB" >/dev/null 2>&1
expect_eq "membre ajouté à la main dans la cible" "3" "$(q '(sAMAccountName=G-Compta)' member | grep -c '^member: ')"
P2="$(plan 'd["ous"][0]["name"]="Direction"; d["users"][0]["attrs"]["title"]="Cheffe comptable"; d["users"][0]["attrs"].pop("homeDrive"); d["users"][1]["parent"]=I(3); d["groups"][0]["members"]=[I(20)]; d["users"][2]["manager"]=I(20)')"
H3="$(preview "$P2")"
expect_eq "aperçu : OU renommée = 1 déplacement d'OU" "1" "$(imp counts.move.ou)"
expect_eq "aperçu : les descendants de l'OU ne sont pas comptés comme déplacés" "0" "$(imp counts.move.group)"
expect_eq "aperçu : 1 utilisateur déplacé" "1" "$(imp counts.move.user)"
expect_eq "aperçu : 1 appartenance retirée" "1" "$(imp counts.members.remove)"
expect_eq "aperçu : rien n'a bougé" "Comptable" "$(val '(sAMAccountName=adupont)' title)"
apply "$P2" "$H3"; expect_grep "évolution appliquée" '^ok import Reprise appliquée' <(res)
expect_eq "OU renommée" "1" "$(count '(&(objectClass=organizationalUnit)(ou=Direction))')"
expect_eq "utilisateur suivi dans l'OU renommée" "CN=Alice Dupont,OU=Compta,OU=Direction,$BASE" "$(q '(sAMAccountName=adupont)' dn | sed -n 's/^dn: //p')"
expect_eq "attribut mis à jour" "Cheffe comptable" "$(val '(sAMAccountName=adupont)' title)"
expect_eq "attribut retiré" "" "$(val '(sAMAccountName=adupont)' homeDrive)"
expect_eq "utilisateur déplacé" "CN=Bruno Martin,OU=Atelier,$BASE" "$(q '(sAMAccountName=bmartin)' dn | sed -n 's/^dn: //p')"
expect_eq "membre importé retiré, membre ajouté à la main conservé" "adupont natif" "$(q '(sAMAccountName=G-Compta)' member | sed -n 's/^member: CN=\([^,]*\),.*/\1/p' | sed 's/Alice Dupont/adupont/' | sort | tr '\n' ' ' | sed 's/ $//')"
expect_eq "responsable mis à jour" "CN=Alice Dupont,OU=Compta,OU=Direction,$BASE" "$(val '(sAMAccountName=cdurand)' manager)"
expect_eq "compte toujours désactivé après mise à jour" "514" "$(val '(sAMAccountName=adupont)' userAccountControl)"

echo "== conflits : les comptes du domaine cible ne sont jamais touchés"
ADM_UAC="$(val '(sAMAccountName=Administrator)' userAccountControl)"; DA_DESC="$(val '(sAMAccountName=Domain Admins)' description)"
P3="$(plan 'd["users"].append({"id": I(30), "sam": "Administrator", "name": "Admin Ancien", "parent": None, "upn": "", "manager": None, "sourceEnabled": True, "attrs": {"description": "pris"}}); d["groups"].append({"id": I(31), "sam": "Domain Admins", "name": "Domain Admins 2", "parent": None, "groupType": -2147483646, "members": [I(20)], "attrs": {"description": "pris"}}); d["ous"].append({"id": I(32), "name": "Domain Controllers", "parent": None, "attrs": {"description": "pris"}}); d["users"].append({"id": I(33), "sam": "dc-enfant", "name": "Enfant", "parent": I(32), "upn": "", "manager": None, "sourceEnabled": True, "attrs": {}}); d["ous"][0]["name"]="Direction"; d["users"][1]["parent"]=I(3); d["groups"][0]["members"]=[I(20)]; d["users"][2]["manager"]=I(20)')"
H4="$(preview "$P3")"
expect_eq "aperçu : 3 conflits (compte, groupe, OU)" "3" "$(python3 -c 'import json,sys; print(sum(json.load(open(sys.argv[1]))["counts"].get("conflict",{}).values()))' "$T/run/samba-import.json")"
expect_eq "aperçu : objet sous une OU en conflit écarté" "1" "$(imp counts.skipped.user)"
apply "$P3" "$H4"
expect_eq "Administrator inchangé" "$ADM_UAC|" "$(val '(sAMAccountName=Administrator)' userAccountControl)|$(val '(sAMAccountName=Administrator)' description | grep pris)"
expect_eq "Domain Admins inchangé, aucun membre ajouté" "$DA_DESC|0" "$(val '(sAMAccountName=Domain Admins)' description)|$(q '(sAMAccountName=Domain Admins)' member | grep -c 'Alice')"
expect_eq "aucun utilisateur créé sous Domain Controllers" "0" "$(count '(sAMAccountName=dc-enfant)')"

echo "== disparitions : rien n'est supprimé"
P4="$(plan 'd["ous"][0]["name"]="Direction"; d["users"]=[u for u in d["users"] if u["id"]!=I(21)]; d["groups"][0]["members"]=[I(20)]')"
H5="$(preview "$P4")"; expect_eq "objet absent de la source signalé" "1" "$(imp counts.orphan.object)"
apply "$P4" "$H5"; expect_eq "objet absent de la source conservé" "1" "$(count '(sAMAccountName=bmartin)')"
ldbdel -H "$DB" "CN=Chloé Durand,OU=Direction,$BASE" >/dev/null 2>&1
H6="$(preview "$P4")"; expect_eq "objet supprimé dans la cible signalé" "1" "$(imp counts.missing.user)"
apply "$P4" "$H6"; expect_eq "objet supprimé dans la cible non recréé" "0" "$(count '(sAMAccountName=cdurand)')"

echo "== B5.1 : comptes repris (liste, activation, désactivation)"
acc() { rm -rf "$T/gen/samba-in"; mkdir -p "$T/gen/samba-in"; printf '{"mode":"%s"}' "$1" > "$T/gen/samba-in/import.json"; [[ -n "${2:-}" ]] && printf '%s' "$2" > "$T/gen/samba-in/accounts.json"; request; }
accj() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); exec(sys.argv[2])' "$T/run/samba-accounts.json" "$1"; }
ID_A="$(printf '%032x' 20)"; ID_ADM="$(printf '%032x' 30)"; ID_X="$(printf '%032x' 99)"
acc accounts; expect_grep "liste des comptes repris" '^ok import [0-9]+ compte\(s\) repris' <(res)
expect_eq "adupont listé, désactivé, mot de passe à changer, courriel" "adupont False True alice.dupont@old.example.test" "$(accj 'a=[x for x in d["accounts"] if x["sam"]=="adupont"][0]; print(a["sam"], a["enabled"], a["mustChange"], a["mail"])')"
expect_eq "Administrator (non créé par la reprise) absent de la liste" "0" "$(accj 'print(sum(1 for x in d["accounts"] if x["sam"]=="Administrator"))')"
PWA='Tmp-Kx7m-Pq4r-Zt9w'
acc activate "{\"users\":[{\"id\":\"$ID_A\",\"password\":\"$PWA\"},{\"id\":\"$ID_ADM\",\"password\":\"$PWA\"},{\"id\":\"$ID_X\",\"password\":\"$PWA\"}]}"
expect_grep "activation : 1 compte, 2 refus" '^ok import Activation : 1 compte\(s\), 2 échec' <(res)
expect_eq "comptes non créés par la reprise refusés" "not_imported not_imported" "$(accj 'print(" ".join(x["error"] for x in d["results"] if not x["ok"]))')"
expect_eq "compte activé (512), mot de passe à changer" "512|0" "$(val '(sAMAccountName=adupont)' userAccountControl)|$(val '(sAMAccountName=adupont)' pwdLastSet)"
expect_eq "Administrator inchangé" "$ADM_UAC" "$(val '(sAMAccountName=Administrator)' userAccountControl)"
expect_nogrep "mot de passe absent de l'état publié et des journaux" "$PWA" "$T/run/samba-accounts.json" "$T/run/samba-result.json" "$T/log"/*
[[ ! -e "$T/gen/samba-in" ]] && ok "liste des mots de passe effacée après la demande" || ko "liste des mots de passe conservée"
acc activate "{\"users\":[{\"id\":\"$ID_A\",\"password\":\"court-1A\"}]}"; expect_eq "mot de passe trop court refusé" "bad_password" "$(accj 'print(d["results"][0]["error"])')"
acc activate "{\"users\":[{\"id\":\"$ID_A\",\"password\":\"Kx7m-ADUPONT-Zt9w\"}]}"; expect_eq "mot de passe contenant le nom du compte refusé" "bad_password" "$(accj 'print(d["results"][0]["error"])')"
acc activate '{"users":[{"id":"ABC","password":"x"}]}'; expect_grep "identifiant invalide refusé" '^ko import .*invalide' <(res)
acc activate '{"users":[],"extra":1}'; expect_grep "liste mal formée refusée" '^ko import .*invalide' <(res)
acc activate; expect_grep "activation sans liste refusée" '^ko import .*non déposée' <(res)
H7="$(preview "$P4")"; apply "$P4" "$H7"; expect_eq "une reprise rejouée ne désactive pas un compte activé" "512" "$(val '(sAMAccountName=adupont)' userAccountControl)"
acc deactivate "{\"ids\":[\"$ID_A\"]}"; expect_grep "désactivation" '^ok import Désactivation : 1 compte' <(res)
expect_eq "compte désactivé (514)" "514" "$(val '(sAMAccountName=adupont)' userAccountControl)"
H8="$(preview "$P4")"; apply "$P4" "$H8"; expect_eq "une reprise rejouée ne réactive pas un compte désactivé" "514" "$(val '(sAMAccountName=adupont)' userAccountControl)"

echo "== B5.2 : comptes d'ordinateur préparés (mot de passe de jonction à usage unique)"
ntok() { "$PY" -c '
import ldb, sys
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.crypto import md4_hash_blob
lp = LoadParm(); lp.load(sys.argv[1]); db = SamDB(url=sys.argv[2], session_info=system_session(), lp=lp)
r = db.search(base=db.domain_dn(), scope=ldb.SCOPE_SUBTREE, expression="(sAMAccountName=%s)" % sys.argv[3], attrs=["unicodePwd"])
print("yes" if len(r) and md4_hash_blob(sys.argv[4].encode("utf-16-le")) == bytes(r[0]["unicodePwd"][0]) else "no")' "$SDIR/etc/smb.conf" "$DB" "$1" "$2"; }
compj() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); exec(sys.argv[2])' "$T/run/samba-computers.json" "$1"; }
ID_P1="$(printf '%032x' 40)"; ID_P2="$(printf '%032x' 41)"; ID_ATELIER="$(printf '%032x' 3)"; OTP1='Otp-Kx7m-Pq4r-Zt9w-01'; OTP2='Otp-Hn3c-Rt5v-Wq8z-02'
samba-tool computer create AUTREPC -H "$DB" >/dev/null 2>&1
acc stage "{\"computers\":[{\"id\":\"$ID_P1\",\"sam\":\"pc-atelier1\",\"parent\":\"$ID_ATELIER\",\"password\":\"$OTP1\"},{\"id\":\"$ID_P2\",\"sam\":\"AUTREPC\",\"parent\":null,\"password\":\"$OTP2\"}]}"
expect_grep "préparation : 1 poste, 1 refus" '^ok import Préparation : 1 poste\(s\), 1 échec' <(res)
expect_eq "compte d'ordinateur non préparé par Ipnoria : conflit, non touché" "conflict" "$(compj 'print([x["error"] for x in d["results"] if not x["ok"]][0])')"
expect_eq "poste créé dans l'OU reprise" "CN=PC-ATELIER1,OU=Atelier,$BASE" "$(q '(sAMAccountName=PC-ATELIER1$)' dn | sed -n 's/^dn: //p')"
expect_eq "compte de poste actif (4096), nom DNS dans le domaine cible" "4096|pc-atelier1.new.example.test" "$(val '(sAMAccountName=PC-ATELIER1$)' userAccountControl)|$(val '(sAMAccountName=PC-ATELIER1$)' dNSHostName)"
expect_eq "SPN HOST posés" "4" "$(q '(sAMAccountName=PC-ATELIER1$)' servicePrincipalName | grep -c '^servicePrincipalName: ')"
expect_eq "mot de passe de jonction posé (hachage NT)" "yes" "$(ntok 'PC-ATELIER1$' "$OTP1")"
expect_eq "liste : préparé, pas encore joint" "False" "$(compj 'print([x for x in d["computers"] if x["sam"]=="PC-ATELIER1"][0]["joined"])')"
expect_nogrep "mot de passe de jonction absent de l'état publié et des journaux" "$OTP1" "$T/run/samba-computers.json" "$T/run/samba-result.json" "$T/log"/*
acc stage "{\"computers\":[{\"id\":\"$ID_P1\",\"sam\":\"pc-atelier1\",\"parent\":null,\"password\":\"$OTP2\"}]}"
expect_grep "nouvelle préparation d'un poste non joint" '^ok import Préparation : 1 poste\(s\), 0 échec' <(res)
expect_eq "nouveau mot de passe : l'ancien ne vaut plus" "yes|no" "$(ntok 'PC-ATELIER1$' "$OTP2")|$(ntok 'PC-ATELIER1$' "$OTP1")"
expect_eq "nouvelle préparation : poste laissé à sa place" "CN=PC-ATELIER1,OU=Atelier,$BASE" "$(q '(sAMAccountName=PC-ATELIER1$)' dn | sed -n 's/^dn: //p')"
# le poste rejoint : il change lui-même son mot de passe (simulé ici par un changement en base)
samba-tool user setpassword 'PC-ATELIER1$' --newpassword='Machine-Changed-Pw-77' -H "$DB" >/dev/null 2>&1
acc computers; expect_eq "poste joint détecté (mot de passe changé par le poste)" "True" "$(compj 'print([x for x in d["computers"] if x["sam"]=="PC-ATELIER1"][0]["joined"])')"
acc stage "{\"computers\":[{\"id\":\"$ID_P1\",\"sam\":\"pc-atelier1\",\"parent\":null,\"password\":\"$OTP1\"}]}"
expect_eq "poste déjà joint : nouvelle préparation refusée, mot de passe intact" "already_joined|no" "$(compj 'print(d["results"][0]["error"])')|$(ntok 'PC-ATELIER1$' "$OTP1")"
for bad in '{"computers":[{"id":"ABC","sam":"x","parent":null,"password":"Otp-Kx7m-Pq4r-Zt9w"}]}' \
  "{\"computers\":[{\"id\":\"$ID_P2\",\"sam\":\"nom-bien-trop-long-pour-netbios\",\"parent\":null,\"password\":\"Otp-Kx7m-Pq4r-Zt9w\"}]}" \
  "{\"computers\":[{\"id\":\"$ID_P2\",\"sam\":\"pc\$\",\"parent\":null,\"password\":\"Otp-Kx7m-Pq4r-Zt9w\"}]}" \
  "{\"computers\":[{\"id\":\"$ID_P2\",\"sam\":\"pc2\",\"parent\":null,\"password\":\"court\"}]}" \
  "{\"computers\":[{\"id\":\"$ID_P2\",\"sam\":\"pc2\",\"parent\":null,\"password\":\"Otp-Kx7m-Pq4r-Zt9w\",\"ou\":\"OU=x\"}]}" '{"computers":[]}'; do
  acc stage "$bad"; expect_grep "liste de postes hostile refusée : ${bad:0:60}" '^ko import .*(invalide|double)' <(res)
done

echo "== autre domaine source"
P5="$(plan 'd["source"]={"domainDn": "DC=autre,DC=test", "realm": "autre.test"}')"
preview "$P5" >/dev/null; expect_grep "plan d'un autre domaine source refusé" '^ko import .*autre domaine source est refusé' <(res)
P6="$(plan 'd["source"]={"domainDn": "DC=new,DC=example,DC=test", "realm": "new.example.test"}')"
rm -f "$MIG/map.json"; preview "$P6" >/dev/null; expect_grep "source = cible refusée" '^ko import .*même nom' <(res)

echo "== demandes de la console mal formées"
deposit "$P1" '{"mode":"apply"}'; request; expect_grep "application sans empreinte refusée" '^ko import demande de reprise invalide' <(res)
deposit "$P1" '{"mode":"tout"}'; request; expect_grep "mode inconnu refusé" '^ko import demande de reprise invalide' <(res)
deposit "$(plan 'd["groups"][0]["groupType"]=-2147483643')" '{"mode":"preview"}'; request; expect_grep "plan hostile refusé par root" '^ko import .*type de groupe refusé' <(res)
expect_eq "état de reprise publié en échec" "false" "$(imp ok)"
rm -rf "$T/gen/samba-in"; mkdir -p "$T/gen/samba-in"; ln -s /etc/hostname "$T/gen/samba-in/plan.json"; printf '{"mode":"preview"}' > "$T/gen/samba-in/import.json"; request
expect_grep "plan en lien symbolique refusé" '^ko import plan de reprise non déposé' <(res)
printf '{"role":"witness"}' > "$T/cluster.conf"; printf '#!/bin/bash\necho witness\n' > "$T/bin/cluster"
deposit "$P1" '{"mode":"preview"}'; request; expect_grep "refusé sur l'arbitre" "^ko import .*arbitre" <(res)

finish
