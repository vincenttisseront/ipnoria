#!/usr/bin/env python3
"""Copie à sens unique de SYSVOL depuis un autre contrôleur du domaine vers le contrôleur hébergé (B3, migration depuis Windows), côté root.

Pourquoi : Windows réplique SYSVOL (stratégies de groupe, scripts) par DFS-R, que Samba ne met pas en œuvre. Un contrôleur d'Ipnoria qui
rejoint un domaine Windows a donc un SYSVOL vide ; la seule voie documentée est une copie à sens unique depuis un contrôleur Windows,
suivie de « samba-tool ntacl sysvolreset » (les droits NT sont recalculés depuis l'annuaire, pas copiés).

Règles :
  - la source est un contrôleur DE CE DOMAINE (adresse connue de l'annuaire local), jamais ce contrôleur ; connexion SMB signée, avec le
    compte d'administration noté à la jonction ; le mot de passe (fichier 0600 déposé par la console) sert à la connexion, puis est oublié ;
  - refus si ce contrôleur détient l'émulateur PDC : les stratégies s'éditent alors ici, une copie depuis un autre contrôleur les écraserait ;
  - seuls <domaine>/Policies, <domaine>/scripts et <domaine>/StarterGPOs sont copiés ; noms revalidés (aucun séparateur, « .. », flux,
    caractère de contrôle, doublon à la casse près), profondeur, nombre de fichiers et volume plafonnés ;
  - la copie est faite à côté (hors du partage), puis échangée d'un coup avec la version en place, gardée comme « copie précédente » ;
  - un fichier changé sur CE contrôleur depuis la dernière copie (ou présent avant la première) fait refuser la copie, avec la liste, sauf
    si l'on force : rien n'est écrasé sans le savoir ;
  - après l'échange : sysvolreset, puis sysvolcheck et comparaison des stratégies de l'annuaire avec leurs dossiers.

Sous-commandes (dernière ligne de la sortie = JSON du résultat) :
  pull CONF ÉTAT PULL.JSON MOTDEPASSE   PULL.JSON = {"server": "<IPv4 d'un contrôleur du domaine>", "force": false}
  restore CONF ÉTAT                     remet la copie précédente (retour arrière), puis sysvolreset
  check CONF ÉTAT                       compare l'annuaire et SYSVOL (lecture seule)
"""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import time

sys.dont_write_bytecode = True   # aucun __pycache__ écrit par root dans /usr/local/lib/ddibuntu
_spec = importlib.util.spec_from_file_location("samba_helper", os.path.join(os.path.dirname(os.path.abspath(__file__)), "samba-helper.py"))
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)
die = H.die

FOLDERS = ("Policies", "scripts", "StarterGPOs")      # Policies est exigé ; les deux autres sont copiés s'ils existent
MAX_FILES = int(os.environ.get("DDI_SYSVOL_MAX_FILES", "50000"))
MAX_TOTAL = int(os.environ.get("DDI_SYSVOL_MAX_BYTES", str(2 * 1024 ** 3)))
MAX_ONE = 256 * 1024 ** 2
MAX_DEPTH = 24
MAX_LIST = 100                                        # détail publié (les compteurs restent exacts)
BAD_NAME = re.compile(r'[\x00-\x1f\x7f/\\:*?"<>|]')
GPO_DIR = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")


def good_name(n):
    return isinstance(n, str) and 0 < len(n) <= 255 and n not in (".", "..") and not BAD_NAME.search(n) and not n.endswith((" ", "."))


def ctx(conf):
    """Contexte du contrôleur local : loadparm, base, domaine, nom NetBIOS du contrôleur, dossier SYSVOL."""
    lp, db = H._samdb(H.confined(conf))
    realm = lp.get("realm").lower()
    try:
        sysvol = lp.get("path", "sysvol")
    except Exception:
        sysvol = None
    if not sysvol:
        sysvol = os.path.join(os.path.dirname(os.path.dirname(conf)), "state", "sysvol")
    return lp, db, realm, lp.get("netbios name").upper(), sysvol


def pdc_holder(db):
    import ldb
    r = db.search(base=db.domain_dn(), scope=ldb.SCOPE_BASE, attrs=["fSMORoleOwner"])
    m = re.search(r"CN=NTDS Settings,CN=([^,]+),", str(r[0]["fSMORoleOwner"][0])) if len(r) and "fSMORoleOwner" in r[0] else None
    return m.group(1).upper() if m else None


def gpo_guids(db):
    import ldb
    base = "CN=Policies,CN=System," + str(db.domain_dn())
    return sorted(str(m["cn"][0]).upper() for m in db.search(base=base, scope=ldb.SCOPE_ONELEVEL, expression="(objectClass=groupPolicyContainer)", attrs=["cn"]))


def manifest(root):
    """Empreintes (SHA-256) des fichiers des dossiers copiés, chemins relatifs à <sysvol>/<domaine> séparés par « / »."""
    out = {}
    for top in FOLDERS:
        base = os.path.join(root, top)
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        for d, dirs, files in os.walk(base):
            dirs[:] = [x for x in dirs if not os.path.islink(os.path.join(d, x))]
            for f in files:
                p = os.path.join(d, f)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                h = hashlib.sha256()
                with open(p, "rb") as fh:                       # NOSONAR : arbre de SYSVOL du contrôleur local, liens symboliques écartés
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                out[os.path.relpath(p, root).replace(os.sep, "/")] = h.hexdigest()
    return out


def load_state(statedir):
    p = os.path.join(statedir, "pull.json")
    if not os.path.isfile(p) or os.path.islink(p):
        return None
    try:
        with open(p, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) and isinstance(d.get("files"), dict) else None
    except (OSError, ValueError):
        return None


def save_state(statedir, d):
    tmp = os.path.join(statedir, ".pull.json.tmp")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as fh:
        json.dump(d, fh, sort_keys=True)
    os.replace(tmp, os.path.join(statedir, "pull.json"))


def consistency(conf, db, root):
    """Stratégies de l'annuaire sans dossier, dossiers sans stratégie, et verdict de sysvolcheck (droits NT)."""
    guids = set(gpo_guids(db))
    pol = os.path.join(root, "Policies")
    dirs = {x.upper() for x in os.listdir(pol) if GPO_DIR.match(x)} if os.path.isdir(pol) else set()
    rc, out, err = H.samba_tool(["ntacl", "sysvolcheck", "-s", conf])
    msg = " ".join((err or out).strip().splitlines()[-2:])[:300] if rc else ""
    return {"directory": len(guids), "folders": len(dirs), "missingFolders": sorted(guids - dirs)[:MAX_LIST], "orphanFolders": sorted(dirs - guids)[:MAX_LIST],
            "acl": {"ok": rc == 0, "message": msg}}


def connect(lp, server_name, realm, account, pw):
    from samba.credentials import Credentials
    from samba.netcmd.gpcommon import smb_connection
    creds = Credentials()
    creds.guess(lp)
    creds.set_username(account)
    creds.set_domain(lp.get("workgroup"))
    creds.set_realm(realm.upper())
    creds.set_password(pw)
    try:
        return smb_connection(server_name, "sysvol", lp=lp, creds=creds)       # connexion SMB signée (exigée par Samba pour les GPO)
    except Exception as e:
        die("connexion SMB au partage SYSVOL de %s impossible : %s" % (server_name, str(e)[:200]))


def download(conn, realm_remote, staging, counts):
    """Télécharge les dossiers copiés dans staging/<domaine>. Tout nom ou toute taille hors des règles fait abandonner la copie."""
    from samba.samba3 import libsmb_samba_internal as libsmb
    attribs = libsmb.FILE_ATTRIBUTE_SYSTEM | libsmb.FILE_ATTRIBUTE_DIRECTORY | libsmb.FILE_ATTRIBUTE_ARCHIVE | libsmb.FILE_ATTRIBUTE_HIDDEN

    def walk(remote, local, depth):
        if depth > MAX_DEPTH:
            die("SYSVOL source trop profond (plus de %d niveaux) : copie abandonnée" % MAX_DEPTH)
        os.mkdir(local, 0o755)
        counts["dirs"] += 1
        seen = set()
        for e in conn.list(remote, attribs=attribs):
            n = e.get("name")
            if n in (".", ".."):
                continue
            if not good_name(n):
                die("nom refusé dans SYSVOL source : %r (sous %s)" % (str(n)[:80], remote))
            if n.lower() in seen:
                die("deux noms identiques à la casse près dans SYSVOL source : %s\\%s" % (remote, n))
            seen.add(n.lower())
            r, loc = remote + "\\" + n, os.path.join(local, n)
            if e.get("attrib", 0) & libsmb.FILE_ATTRIBUTE_DIRECTORY:
                walk(r, loc, depth + 1)
                continue
            size = int(e.get("size", 0) or 0)
            counts["files"] += 1
            counts["bytes"] += size
            if counts["files"] > MAX_FILES or size > MAX_ONE or counts["bytes"] > MAX_TOTAL:
                die("SYSVOL source au-delà des limites (%d fichiers, %d Mio au plus, %d Mio par fichier) : copie abandonnée"
                    % (MAX_FILES, MAX_TOTAL >> 20, MAX_ONE >> 20))
            data = conn.loadfile(r)
            if len(data) > MAX_ONE:
                die("fichier trop volumineux dans SYSVOL source : %s" % r)
            fd = os.open(loc, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            mt = e.get("mtime")
            if isinstance(mt, (int, float)) and mt > 0:
                os.utime(loc, (mt, mt))

    top = os.path.join(staging, "domain")
    os.mkdir(top, 0o755)
    names = {e["name"].lower(): e for e in conn.list(realm_remote, attribs=attribs) if isinstance(e.get("name"), str)}
    if "policies" not in names:
        die("aucun dossier Policies dans le SYSVOL source (\\%s) : copie abandonnée" % realm_remote)
    for f in FOLDERS:
        e = names.get(f.lower())
        if e and e.get("attrib", 0) & libsmb.FILE_ATTRIBUTE_DIRECTORY:
            walk(realm_remote + "\\" + e["name"], os.path.join(top, f), 1)
    return top


def swap(sysvol, realm, statedir, new_top):
    """Échange d'un coup : <sysvol>/<domaine> devient la copie précédente, la nouvelle copie prend sa place. Le reste du dossier du domaine
    (hors des dossiers copiés) est conservé."""
    live = os.path.join(sysvol, realm)
    prev = os.path.join(statedir, "prev")
    shutil.rmtree(prev, ignore_errors=True)
    if os.path.isdir(live) and not os.path.islink(live):
        for x in os.listdir(live):
            src = os.path.join(live, x)
            if x in FOLDERS:
                continue
            if os.path.isdir(src) and not os.path.islink(src):
                shutil.copytree(src, os.path.join(new_top, x), symlinks=True)
            else:
                shutil.copy2(src, new_top, follow_symlinks=False)
        os.replace(live, prev)
    os.replace(new_top, live)


def cmd_pull(conf, statedir, pull_path, pw_path):
    t0 = time.time()
    d = H.load_json(pull_path)
    if set(d) - {"mode", "server", "force"} or d.get("mode", "pull") != "pull":
        die("champ inattendu dans la demande de copie")
    server = H.norm_address(d.get("server"))
    if not server:
        die("adresse du contrôleur source invalide")
    force = d.get("force", False) is True
    pw = H.read_small(pw_path, 1024).decode("utf-8", "replace").rstrip("\n")
    if not (1 <= len(pw) <= 128) or any(ord(c) < 32 or ord(c) == 127 for c in pw):
        die("mot de passe : 1 à 128 caractères, sans caractère de contrôle")
    lp, db, realm, me, sysvol = ctx(conf)
    holder = pdc_holder(db)
    if holder == me:
        die("ce contrôleur détient l'émulateur PDC : les stratégies s'éditent ici, une copie depuis un autre contrôleur les écraserait")
    peer = next((p for p in H.peers(conf) if server in p.get("addresses", [])), None)
    if peer is None:
        die("%s n'est l'adresse d'aucun contrôleur de ce domaine connu de l'annuaire local" % server)
    if str(peer.get("name", "")).upper() == me:
        die("%s est ce contrôleur lui-même" % server)
    statedir = H.confined(statedir)
    os.makedirs(statedir, 0o700, exist_ok=True)
    live = os.path.join(sysvol, realm)
    before = manifest(live) if os.path.isdir(live) else {}
    state = load_state(statedir)
    ref = state["files"] if state else {}
    local_changes = sorted(p for p in set(before) | set(ref) if before.get(p) != ref.get(p))
    if local_changes and not force:
        print(json.dumps({"ok": False, "reason": "local_changes", "localChanges": local_changes[:MAX_LIST], "localChangesCount": len(local_changes),
                          "firstPull": state is None, "server": server}, ensure_ascii=False))
        sys.exit(3)
    account = H.account_of(conf)
    staging = os.path.join(statedir, "staging")
    shutil.rmtree(staging, ignore_errors=True)
    os.mkdir(staging, 0o700)
    counts = {"files": 0, "dirs": 0, "bytes": 0}
    try:
        conn = connect(lp, peer.get("fqdn") or server, realm, account, pw)
        roots = {e["name"].lower(): e["name"] for e in conn.list("", attribs=0x10) if isinstance(e.get("name"), str)}
        if realm not in roots:
            die("le partage SYSVOL de %s ne contient pas le dossier %s" % (server, realm))
        top = download(conn, roots[realm], staging, counts)
        after = manifest(top)
        added = sorted(set(after) - set(before))
        removed = sorted(set(before) - set(after))
        changed = sorted(p for p in set(after) & set(before) if after[p] != before[p])
        swap(sysvol, realm, statedir, top)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    rc, out, err = H.samba_tool(["ntacl", "sysvolreset", "-s", conf])
    reset = {"ok": rc == 0, "message": " ".join((err or out).strip().splitlines()[-2:])[:300] if rc else ""}
    save_state(statedir, {"at": int(time.time()), "server": server, "files": manifest(live)})
    res = {"ok": True, "mode": "pull", "server": server, "source": peer.get("name"), "account": account, "forced": bool(local_changes),
           "counts": {**counts, "added": len(added), "changed": len(changed), "removed": len(removed), "overwrittenLocal": len(local_changes)},
           "removed": removed[:MAX_LIST], "reset": reset, "check": consistency(conf, db, live), "seconds": round(time.time() - t0, 1)}
    print(json.dumps(res, ensure_ascii=False))


def cmd_restore(conf, statedir):
    lp, db, realm, me, sysvol = ctx(conf)
    statedir = H.confined(statedir)
    prev = os.path.join(statedir, "prev")
    if not os.path.isdir(prev) or os.path.islink(prev):
        die("aucune copie précédente à remettre")
    live = os.path.join(sysvol, realm)
    tmp = os.path.join(statedir, "undo")
    shutil.rmtree(tmp, ignore_errors=True)
    if os.path.isdir(live):
        os.replace(live, tmp)
    os.replace(prev, live)
    if os.path.isdir(tmp):
        os.replace(tmp, prev)                                  # un second retour arrière annule le premier
    rc, out, err = H.samba_tool(["ntacl", "sysvolreset", "-s", conf])
    save_state(statedir, {"at": int(time.time()), "server": None, "files": manifest(live)})
    print(json.dumps({"ok": True, "mode": "restore", "reset": {"ok": rc == 0, "message": "" if rc == 0 else (err or out)[-300:]},
                      "check": consistency(conf, db, live)}, ensure_ascii=False))


def cmd_check(conf, statedir):
    lp, db, realm, me, sysvol = ctx(conf)
    st = load_state(H.confined(statedir))
    live = os.path.join(sysvol, realm)
    print(json.dumps({"ok": True, "mode": "check", "lastPull": {"at": st.get("at"), "server": st.get("server")} if st else None,
                      "check": consistency(conf, db, live)}, ensure_ascii=False))


def main():
    a = sys.argv[1:]
    if len(a) == 5 and a[0] == "pull":
        cmd_pull(*a[1:])
    elif len(a) == 3 and a[0] == "restore":
        cmd_restore(*a[1:])
    elif len(a) == 3 and a[0] == "check":
        cmd_check(*a[1:])
    else:
        die("usage : samba-sysvol.py pull CONF ÉTAT PULL.JSON MOTDEPASSE | restore CONF ÉTAT | check CONF ÉTAT", 2)


if __name__ == "__main__":
    main()
