#!/usr/bin/env python3
"""Reprise de l'annuaire d'un AD source dans le domaine Samba hébergé (itération B5.0), côté root.

La console lit l'AD source (lecture seule, LDAPS) et dépose un PLAN : unités d'organisation, groupes, utilisateurs, avec leur identifiant
dans la source (objectGUID). Ce script le traite comme hostile : chaque champ est revalidé (forme, longueur, références, cycles), seuls
quelques attributs sans effet sur la sécurité sont écrits, et rien du plan ne devient un DN ou un filtre sans échappement.

Règles qui rendent la reprise rejouable sans risque, tant que l'ancien AD reste en service :
  - une table de correspondance (identifiant source → objectGUID cible), propre à root, désigne les objets que la reprise a CRÉÉS ; elle ne
    modifie, ne déplace et ne vide jamais un objet qu'elle n'a pas créé (un nom déjà pris dans le domaine cible est un conflit, signalé) ;
  - rien n'est supprimé : un objet disparu de la source est signalé (« absent de la source »), jamais effacé ;
  - les comptes sont créés DÉSACTIVÉS, avec un mot de passe aléatoire que personne ne connaît, à changer à la première ouverture de
    session ; la reprise ne réactive jamais un compte (l'activation se fera vague par vague) ;
  - l'appartenance aux groupes privilégiés du domaine (RID < 1000, groupes intégrés) n'est jamais reprise ;
  - « apply » n'agit que sur le plan exact dont l'aperçu a été publié (empreinte SHA-256), dans les 24 heures ;
  - le domaine source est fixé à la première application : un plan d'un autre domaine est refusé.

Sous-commandes (sortie = JSON du résultat) :
  preview CONF PLAN MAPDIR        calcule ce que ferait l'application, sans rien écrire dans l'annuaire ; mémorise l'empreinte du plan
  apply CONF PLAN MAPDIR EMPREINTE   applique le plan si son empreinte est celle du dernier aperçu (moins de 24 h)
  check PLAN                      valide le plan seul (tests)

B5.1 — comptes repris (vagues) ; seuls les comptes CRÉÉS PAR LA REPRISE (table de correspondance) sont touchés :
  accounts CONF MAPDIR            liste les comptes repris (nom, UPN, courriel, actif, mot de passe à changer, dernière connexion) ; aucun secret
  activate CONF MAPDIR FICHIER    pose le mot de passe temporaire fourni (fichier 0600 déposé par la console, effacé après), « à changer à la
                                  prochaine ouverture de session », et réactive le compte ; le mot de passe n'est ni journalisé ni renvoyé
  deactivate CONF MAPDIR FICHIER  désactive les comptes listés (retour arrière d'une vague)

B5.2 — postes (bascule vers le domaine hébergé) ; seuls les comptes d'ordinateur PRÉPARÉS PAR IPNORIA sont touchés :
  stage CONF MAPDIR FICHIER       prépare le compte du poste (créé s'il n'existe pas, dans l'OU reprise correspondante) avec le mot de passe de
                                  jonction à usage unique fourni (fichier 0600, effacé après) ; refuse un poste déjà joint (son mot de passe a
                                  changé depuis la préparation : le réinitialiser casserait sa relation avec le domaine)
  computers CONF MAPDIR           liste les postes préparés (joint ou non, système déclaré, dernière connexion) ; aucun secret
"""
import hashlib
import importlib.util
import json
import os
import re
import secrets
import string
import sys
import time

sys.dont_write_bytecode = True   # aucun __pycache__ écrit par root dans /usr/local/lib/ddibuntu
_spec = importlib.util.spec_from_file_location("samba_helper", os.path.join(os.path.dirname(os.path.abspath(__file__)), "samba-helper.py"))
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)
die = H.die

MAX_PLAN = 64 * 1024 * 1024
MAX_OBJECTS = 50000
MAX_DEPTH = 20
PREVIEW_TTL = 24 * 3600
MAX_ITEMS = 300                          # détail publié par catégorie (les compteurs restent exacts)
ID = re.compile(r"^[0-9a-f]{32}$")
CTRL = re.compile(r"[\x00-\x1f\x7f]")
SAM_BAD = re.compile(r'["/\\\[\]:;|=,+*?<>@\x00-\x1f\x7f]')
DOMAIN_DN = re.compile(r"^(?:dc=[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?,)*dc=[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# global, domaine local, universel ; sécurité (bit 0x80000000) ou distribution. Jamais un groupe intégré (bit 0x1) ni de type « application ».
GROUP_TYPES = {2, 4, 8, -2147483646, -2147483644, -2147483640}
USER_ATTRS = {
    "givenName": 64, "sn": 64, "initials": 6, "displayName": 256, "description": 1024, "mail": 256, "telephoneNumber": 64, "mobile": 64,
    "title": 128, "department": 64, "company": 64, "physicalDeliveryOfficeName": 128, "employeeID": 16, "scriptPath": 260,
    "homeDirectory": 260, "homeDrive": 3,
}
GROUP_ATTRS = {"description": 1024, "mail": 256}
OU_ATTRS = {"description": 1024}
UAC_DISABLED_NORMAL = 0x0202             # NORMAL_ACCOUNT | ACCOUNTDISABLE


# ---- Validation du plan (aucune confiance dans la console) ----
def _text(v, what, maxlen, required=False):
    if v is None or v == "":
        if required:
            die("%s : valeur manquante" % what)
        return ""
    if not isinstance(v, str) or len(v) > maxlen or CTRL.search(v) or v != v.strip() and not v.strip():
        die("%s : valeur invalide" % what)
    return v


def _name(v, what):
    v = _text(v, what, 64, True)
    if not v.strip():
        die("%s : nom vide" % what)
    return v


def _sam(v, what, maxlen):
    v = _text(v, what, maxlen, True)
    if SAM_BAD.search(v) or v.endswith(".") or v.endswith("$") or not v.strip():
        die("%s : nom de compte invalide" % what)
    return v


def _attrs(d, allowed, what):
    if not isinstance(d, dict) or set(d) - set(allowed):
        die("%s : attributs inattendus" % what)
    out = {}
    for k, n in allowed.items():
        v = _text(d.get(k), "%s.%s" % (what, k), n)
        if k == "homeDrive" and v and not re.fullmatch(r"[A-Z]:", v):
            die("%s.homeDrive : lecteur invalide" % what)
        if v:
            out[k] = v
    return out


def validate(plan):
    if not isinstance(plan, dict) or set(plan) != {"version", "source", "at", "ous", "groups", "users"} or plan["version"] != 1:
        die("plan invalide : champs inattendus ou version inconnue")
    src = plan["source"]
    if not isinstance(src, dict) or set(src) != {"domainDn", "realm"}:
        die("plan invalide : source")
    ddn = _text(src["domainDn"], "source.domainDn", 255, True).lower()
    if not DOMAIN_DN.match(ddn):
        die("plan invalide : DN du domaine source")
    realm = _text(src["realm"], "source.realm", 255, True).lower()
    if realm != ".".join(p[3:] for p in ddn.split(",")):
        die("plan invalide : nom DNS du domaine source")
    if not isinstance(plan["at"], int) or plan["at"] <= 0:
        die("plan invalide : date")
    for k in ("ous", "groups", "users"):
        if not isinstance(plan[k], list) or len(plan[k]) > MAX_OBJECTS:
            die("plan invalide : %s" % k)
    seen, sams, upns = set(), set(), set()

    def ident(v, what):
        if not isinstance(v, str) or not ID.match(v) or v in seen:
            die("%s : identifiant invalide ou en double" % what)
        seen.add(v)
        return v

    def unique_sam(v, what):
        if v.lower() in sams:
            die("%s : nom de compte en double" % what)
        sams.add(v.lower())

    ous = []
    for i, o in enumerate(plan["ous"]):
        w = "ou[%d]" % i
        if not isinstance(o, dict) or set(o) != {"id", "name", "parent", "attrs"}:
            die("%s : champs inattendus" % w)
        ous.append({"id": ident(o["id"], w), "name": _name(o["name"], w + ".name"), "parent": o["parent"], "attrs": _attrs(o["attrs"], OU_ATTRS, w)})
    ou_ids = {o["id"] for o in ous}
    parent_of = {}
    for o in ous:
        if o["parent"] is not None and (o["parent"] not in ou_ids or o["parent"] == o["id"]):
            die("ou %s : parent inconnu" % o["id"])
        parent_of[o["id"]] = o["parent"]
    depth = {}
    for o in ous:          # cycles et profondeur
        chain, cur = [], o["id"]
        while cur is not None:
            if cur in chain or len(chain) > MAX_DEPTH:
                die("ou %s : cycle ou profondeur excessive" % o["id"])
            chain.append(cur)
            cur = parent_of[cur]
        depth[o["id"]] = len(chain)
    groups = []
    for i, g in enumerate(plan["groups"]):
        w = "group[%d]" % i
        if not isinstance(g, dict) or set(g) != {"id", "sam", "name", "parent", "groupType", "members", "attrs"}:
            die("%s : champs inattendus" % w)
        if not isinstance(g["groupType"], int) or isinstance(g["groupType"], bool) or g["groupType"] not in GROUP_TYPES:
            die("%s : type de groupe refusé" % w)
        if g["parent"] is not None and g["parent"] not in ou_ids:
            die("%s : parent inconnu" % w)
        if not isinstance(g["members"], list) or len(g["members"]) > MAX_OBJECTS or any(not isinstance(m, str) for m in g["members"]):
            die("%s : membres invalides" % w)
        sam = _sam(g["sam"], w + ".sam", 64)
        unique_sam(sam, w)
        groups.append({"id": ident(g["id"], w), "sam": sam, "name": _name(g["name"], w + ".name"), "parent": g["parent"],
                       "groupType": g["groupType"], "members": list(dict.fromkeys(g["members"])), "attrs": _attrs(g["attrs"], GROUP_ATTRS, w)})
    users = []
    for i, u in enumerate(plan["users"]):
        w = "user[%d]" % i
        if not isinstance(u, dict) or set(u) != {"id", "sam", "name", "parent", "upn", "manager", "sourceEnabled", "attrs"}:
            die("%s : champs inattendus" % w)
        if u["parent"] is not None and u["parent"] not in ou_ids:
            die("%s : parent inconnu" % w)
        if not isinstance(u["sourceEnabled"], bool):
            die("%s : état invalide" % w)
        upn = _text(u["upn"], w + ".upn", 64)
        if upn and (re.search(r"[\s@]", upn) or upn.startswith(".") or upn.endswith(".")):
            die("%s.upn : préfixe invalide" % w)
        if upn:
            if upn.lower() in upns:
                die("%s.upn : en double" % w)
            upns.add(upn.lower())
        sam = _sam(u["sam"], w + ".sam", 20)
        unique_sam(sam, w)
        users.append({"id": ident(u["id"], w), "sam": sam, "name": _name(u["name"], w + ".name"), "parent": u["parent"], "upn": upn,
                      "manager": u["manager"], "sourceEnabled": u["sourceEnabled"], "attrs": _attrs(u["attrs"], USER_ATTRS, w)})
    user_ids = {u["id"] for u in users}
    member_ids = user_ids | {g["id"] for g in groups}
    for u in users:
        if u["manager"] is not None and (u["manager"] not in user_ids or u["manager"] == u["id"]):
            die("utilisateur %s : responsable inconnu" % u["id"])
    for g in groups:
        if any(m not in member_ids or m == g["id"] for m in g["members"]):
            die("groupe %s : membre inconnu" % g["id"])
    ous.sort(key=lambda o: depth[o["id"]])
    return {"domainDn": ddn, "realm": realm, "at": plan["at"], "ous": ous, "groups": groups, "users": users}


def read_plan(path):
    data = H.read_small(path, MAX_PLAN)
    try:
        plan = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        die("plan illisible (JSON invalide)")
    return hashlib.sha256(data).hexdigest(), validate(plan)


# ---- Table de correspondance (root seul) ----
def _write_json(path, obj):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)   # NOSONAR : dossier confiné par H.confined() (run), sans lien symbolique
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, sort_keys=True)
    os.replace(tmp, path)   # NOSONAR : même dossier confiné


def load_map(mapdir):
    p = os.path.join(mapdir, "map.json")
    if not os.path.exists(p):
        return {"source": None, "objects": {}}
    d = json.loads(H.read_small(p, MAX_PLAN).decode("utf-8"))
    if not isinstance(d, dict) or not isinstance(d.get("objects"), dict):
        die("table de correspondance illisible")
    return d


# ---- Domaine cible ----
class Target:
    def __init__(self, conf):
        import ldb
        from samba.auth import system_session
        from samba.param import LoadParm
        from samba.samdb import SamDB
        self.ldb = ldb
        lp = LoadParm()
        lp.load(conf)
        self.db = SamDB(url=os.path.join(lp.get("private dir"), "sam.ldb"), session_info=system_session(), lp=lp)
        self.base = str(self.db.domain_dn())
        self.realm = lp.get("realm").lower()
        self.netbios = (lp.get("workgroup") or "").upper()
        self.users_dn = "CN=Users," + self.base

    def guid_of(self, res):
        from samba.dcerpc import misc
        from samba.ndr import ndr_unpack
        return str(ndr_unpack(misc.GUID, res["objectGUID"][0]))

    def by_guid(self, guid, attrs):
        ldb = self.ldb
        try:
            r = self.db.search(base="<GUID=%s>" % guid, scope=ldb.SCOPE_BASE, attrs=attrs, controls=["extended_dn:1:1"])
        except ldb.LdbError as e:
            if e.args[0] == ldb.ERR_NO_SUCH_OBJECT:
                return None
            raise
        return r[0] if len(r) else None

    def owner_of(self, attr, value):
        """GUID de l'objet qui porte déjà cette valeur (sAMAccountName, userPrincipalName), ou None."""
        ldb = self.ldb
        r = self.db.search(base=self.base, scope=ldb.SCOPE_SUBTREE, expression="(%s=%s)" % (attr, ldb.binary_encode(value)), attrs=["objectGUID"])
        return self.guid_of(r[0]) if len(r) else None

    def child(self, parent, attr, value):
        dn = self.ldb.Dn(self.db, parent)
        c = self.ldb.Dn(self.db, "%s=x" % attr)
        c.set_component(0, attr, value)
        dn.add_child(c)
        return str(dn)

    def same_dn(self, a, b):
        return self.ldb.Dn(self.db, a) == self.ldb.Dn(self.db, b)


GUID_IN_EXT = re.compile(r"<GUID=([0-9a-fA-F-]{36})>")


def ext_guid(v):
    m = GUID_IN_EXT.search(str(v))
    return m.group(1).lower() if m else None


def plain_dn(v):
    """DN sans sa partie étendue (<GUID=…>;<SID=…>;DN)."""
    s = str(v)
    while s.startswith("<"):
        s = s[s.index(">") + 1:].lstrip(";")
    return s


def random_password(avoid=()):
    """40 caractères aléatoires, quatre catégories, sans le nom du compte (règle de complexité du domaine) ; jamais écrit nulle part."""
    alphabet = string.ascii_letters + string.digits + "!#%+-.=_"
    bad = [a.lower() for a in avoid if a and len(a) >= 3]
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(40))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw) and any(c in "!#%+-.=_" for c in pw) \
                and not any(b in pw.lower() for b in bad):
            return pw


class Run:
    def __init__(self, target, plan, mp, apply):
        self.t, self.plan, self.map, self.apply = target, plan, mp, apply
        self.dn = {}            # identifiant source → DN cible (réel, ou prévu en aperçu)
        self.guid = {}          # identifiant source → GUID cible (« new:<id> » pour un objet que l'aperçu créerait)
        self.counts = {}
        self.items = {}
        self.dirty = False
        self.planned = set()    # DN prévus par ce plan (deux objets ne peuvent viser le même emplacement)
        self.renamed = []       # aperçu : (ancien DN, nouveau DN) des unités déplacées, pour situer leurs descendants

    def where(self, dn):
        """DN actuel vu par l'aperçu : un objet sous une unité qu'il déplacerait est déjà sous son nouvel emplacement."""
        low = dn.lower()
        for old, new in self.renamed:
            if low.endswith("," + old.lower()):
                return dn[:len(dn) - len(old)] + new
        return dn

    def note(self, op, kind, name, detail=""):
        self.counts.setdefault(op, {}).setdefault(kind, 0)
        self.counts[op][kind] += 1
        lst = self.items.setdefault(op, [])
        if len(lst) < MAX_ITEMS:
            lst.append({"kind": kind, "name": name[:256], "detail": detail[:300]})

    def save_map(self, mapdir):
        if self.apply and self.dirty:
            _write_json(os.path.join(mapdir, "map.json"), self.map)
            self.dirty = False

    def parent_dn(self, parent_id, default):
        return self.dn.get(parent_id) if parent_id is not None else default

    # ---- un objet : création, ou mise à jour d'un objet créé par la reprise ----
    def object(self, kind, o, desired_dn, add_msg, attrs_want, extra_check=None):
        ldb = self.t.ldb
        name = o.get("sam") or o["name"]
        if desired_dn is None:
            self.note("skipped", kind, name, "unité parente non reprise")
            return
        mapped = self.map["objects"].get(o["id"])
        if mapped:
            cur = self.t.by_guid(mapped, ["objectGUID"] + list(attrs_want))
            if cur is None:
                self.note("missing", kind, name, "supprimé du domaine cible : non recréé")
                return
            self.guid[o["id"]] = mapped
            cur_dn = str(cur.dn) if self.apply else self.where(str(cur.dn))
            changes = []
            m = ldb.Message()
            m.dn = cur.dn
            for k, want in attrs_want.items():
                have = [str(x) for x in cur[k]] if k in cur else []
                if want in (None, ""):
                    if have:
                        m[k] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, k)
                        changes.append(k)
                elif have != [str(want)]:
                    if extra_check and not extra_check(k, str(want), mapped):
                        self.note("warning", kind, name, "%s %s déjà porté par un autre objet : non modifié" % (k, want))
                        continue
                    m[k] = ldb.MessageElement(str(want), ldb.FLAG_MOD_REPLACE, k)
                    changes.append(k)
            moved = not self.t.same_dn(cur_dn, desired_dn)
            if moved and desired_dn.lower() in self.planned:
                self.note("conflict", kind, name, "un autre objet du plan vise le même emplacement : non déplacé")
                moved = False
            self.planned.add((desired_dn if moved else cur_dn).lower())
            if self.apply:
                try:
                    if changes:
                        self.t.db.modify(m)
                    if moved:
                        self.t.db.rename(cur_dn, desired_dn)
                except ldb.LdbError as e:
                    self.note("error", kind, name, str(e.args[1] if len(e.args) > 1 else e))
                    self.dn[o["id"]] = cur_dn
                    return
            self.dn[o["id"]] = desired_dn if moved else cur_dn
            if moved:
                if kind == "ou" and not self.apply:
                    self.renamed.append((cur_dn, desired_dn))
                self.note("move", kind, name, desired_dn)
            if changes:
                self.note("update", kind, name, ", ".join(changes))
            if not moved and not changes:
                self.note("unchanged", kind, name)
            return
        # objet nouveau : le nom de compte ne doit appartenir à personne dans le domaine cible
        if o.get("sam"):
            owner = self.t.owner_of("sAMAccountName", o["sam"])
            if owner:
                self.note("conflict", kind, name, "nom de compte déjà pris dans le domaine cible : objet non touché")
                return
        try:
            existing = self.t.db.search(base=desired_dn, scope=ldb.SCOPE_BASE, attrs=["objectGUID"])
        except ldb.LdbError:
            existing = []
        if len(existing) or desired_dn.lower() in self.planned:
            self.note("conflict", kind, name, "un objet du même nom existe déjà à cet emplacement : objet non touché")
            return
        self.planned.add(desired_dn.lower())
        if not self.apply:
            self.dn[o["id"]] = desired_dn
            self.guid[o["id"]] = "new:" + o["id"]
            self.note("create", kind, name, desired_dn)
            return
        msg = {"dn": desired_dn}
        msg.update(add_msg)
        try:
            self.t.db.transaction_start()
            try:
                self.t.db.add(msg)
                if kind == "user":
                    m = ldb.Message()
                    m.dn = ldb.Dn(self.t.db, desired_dn)
                    m["unicodePwd"] = ldb.MessageElement(('"%s"' % random_password((o.get("sam"), o["name"], o.get("attrs", {}).get("displayName")))).encode("utf-16-le"), ldb.FLAG_MOD_REPLACE, "unicodePwd")
                    m["pwdLastSet"] = ldb.MessageElement("0", ldb.FLAG_MOD_REPLACE, "pwdLastSet")
                    self.t.db.modify(m)
                r = self.t.db.search(base=desired_dn, scope=ldb.SCOPE_BASE, attrs=["objectGUID"])
                g = self.t.guid_of(r[0])
                self.t.db.transaction_commit()
            except Exception:
                self.t.db.transaction_cancel()
                raise
        except ldb.LdbError as e:
            self.note("error", kind, name, str(e.args[1] if len(e.args) > 1 else e))
            return
        self.map["objects"][o["id"]] = g
        self.dirty = True
        self.dn[o["id"]] = desired_dn
        self.guid[o["id"]] = g
        self.note("create", kind, name, desired_dn)

    def upn_ok(self, k, want, mapped_guid):
        if k != "userPrincipalName" and k != "sAMAccountName":
            return True
        owner = self.t.owner_of(k, want)
        return owner is None or owner == mapped_guid

    def run(self, mapdir):
        p, t = self.plan, self.t
        for o in p["ous"]:
            dn = None
            parent = self.parent_dn(o["parent"], t.base)
            if parent:
                dn = t.child(parent, "OU", o["name"])
            add = {"objectClass": "organizationalUnit"}
            add.update(o["attrs"])
            self.object("ou", o, dn, add, {k: o["attrs"].get(k) for k in OU_ATTRS})
            self.save_map(mapdir)
        for g in p["groups"]:
            parent = self.parent_dn(g["parent"], t.users_dn)
            dn = t.child(parent, "CN", g["name"]) if parent else None
            add = {"objectClass": "group", "sAMAccountName": g["sam"], "groupType": str(g["groupType"])}
            add.update(g["attrs"])
            want = {k: g["attrs"].get(k) for k in GROUP_ATTRS}
            want.update({"sAMAccountName": g["sam"], "groupType": str(g["groupType"])})
            self.object("group", g, dn, add, want, self.upn_ok)
            self.save_map(mapdir)
        for u in p["users"]:
            parent = self.parent_dn(u["parent"], t.users_dn)
            dn = t.child(parent, "CN", u["name"]) if parent else None
            upn = ("%s@%s" % (u["upn"], t.realm)) if u["upn"] else ""
            add = {"objectClass": "user", "sAMAccountName": u["sam"], "userAccountControl": str(UAC_DISABLED_NORMAL)}
            add.update(u["attrs"])
            mapped = self.map["objects"].get(u["id"])
            if upn and not mapped:
                if t.owner_of("userPrincipalName", upn):
                    self.note("warning", "user", u["sam"], "userPrincipalName %s déjà porté par un autre objet : non posé" % upn)
                else:
                    add["userPrincipalName"] = upn
            want = {k: u["attrs"].get(k) for k in USER_ATTRS}
            want.update({"sAMAccountName": u["sam"], "userPrincipalName": upn or None})
            self.object("user", u, dn, add, want, self.upn_ok)
            self.save_map(mapdir)
        self.managers()
        self.members()
        known = {o["id"] for k in ("ous", "groups", "users") for o in p[k]}
        for sid, g in self.map["objects"].items():
            if sid not in known:
                cur = t.by_guid(g, ["sAMAccountName", "name"])
                label = str(cur["sAMAccountName"][0]) if cur is not None and "sAMAccountName" in cur else (str(cur["name"][0]) if cur is not None and "name" in cur else g)
                self.note("orphan", "object", label, "absent de la source (ou exclu) : conservé, jamais supprimé")
        self.save_map(mapdir)

    def managers(self):
        ldb = self.t.ldb
        for u in self.plan["users"]:
            g = self.guid.get(u["id"])
            if not g:
                continue
            want = self.guid.get(u["manager"]) if u["manager"] else None
            if g.startswith("new:") or (want or "").startswith("new:"):
                if want:            # aperçu : le compte (ou son responsable) serait créé, le lien avec
                    self.note("update", "user", u["sam"], "manager")
                continue
            cur = self.t.by_guid(g, ["manager"])
            if cur is None:
                continue
            have = ext_guid(cur["manager"][0]) if "manager" in cur else None
            if (want or None) == have:
                continue
            if self.apply:
                m = ldb.Message()
                m.dn = cur.dn
                m["manager"] = ldb.MessageElement(self.dn[u["manager"]], ldb.FLAG_MOD_REPLACE, "manager") if want else ldb.MessageElement([], ldb.FLAG_MOD_DELETE, "manager")
                try:
                    self.t.db.modify(m)
                except ldb.LdbError as e:
                    self.note("error", "user", u["sam"], str(e.args[1] if len(e.args) > 1 else e))
                    continue
            self.note("update", "user", u["sam"], "manager")

    def members(self):
        ldb = self.t.ldb
        imported = {v.lower() for v in self.map["objects"].values()}
        for grp in self.plan["groups"]:
            g = self.guid.get(grp["id"])
            if not g:
                continue
            want = {}
            for mid in grp["members"]:
                mg = self.guid.get(mid)
                if mg:
                    want[mg.lower()] = self.dn[mid]
            if g.startswith("new:"):
                have = set()
                cur = None
            else:
                cur = self.t.by_guid(g, ["member"])
                have = {ext_guid(v) for v in cur["member"]} if cur is not None and "member" in cur else set()
                have.discard(None)
            add = [want[x] for x in want if x not in have]
            remove = [x for x in have if x in imported and x not in want]
            if not add and not remove:
                continue
            if self.apply and cur is not None:
                vals = {ext_guid(v): plain_dn(v) for v in cur["member"]} if "member" in cur else {}
                m = ldb.Message()
                m.dn = cur.dn
                if add:
                    m["a"] = ldb.MessageElement(add, ldb.FLAG_MOD_ADD, "member")
                if remove:
                    m["d"] = ldb.MessageElement([vals[x] for x in remove], ldb.FLAG_MOD_DELETE, "member")
                try:
                    self.t.db.modify(m)
                except ldb.LdbError as e:
                    self.note("error", "group", grp["sam"], str(e.args[1] if len(e.args) > 1 else e))
                    continue
            if add:
                self.note("member_add", "group", grp["sam"], "+%d" % len(add))
                self.counts.setdefault("members", {"add": 0, "remove": 0})["add"] += len(add)
            if remove:
                self.note("member_remove", "group", grp["sam"], "-%d" % len(remove))
                self.counts.setdefault("members", {"add": 0, "remove": 0})["remove"] += len(remove)


def run(mode, conf, plan_path, mapdir, expected=None):
    conf = H.confined(conf)
    mapdir = H.confined(mapdir)
    os.makedirs(mapdir, mode=0o700, exist_ok=True)   # NOSONAR : chemin confiné par H.confined() ci-dessus
    digest, plan = read_plan(plan_path)
    mp = load_map(mapdir)
    if mp.get("source") and mp["source"] != plan["domainDn"]:
        die("ce domaine a déjà reçu une reprise depuis %s : un plan d'un autre domaine source est refusé" % mp["source"])
    pv_path = os.path.join(mapdir, "preview.json")
    if mode == "apply":
        pv = json.loads(H.read_small(pv_path).decode("utf-8")) if os.path.exists(pv_path) else {}
        if not expected or expected != digest or pv.get("sha256") != digest:
            die("ce plan n'est pas celui du dernier aperçu : refaire l'aperçu avant d'appliquer")
        if time.time() - pv.get("at", 0) > PREVIEW_TTL:
            die("l'aperçu a plus de 24 heures : le refaire avant d'appliquer")
    target = Target(conf)
    if target.realm == plan["realm"]:
        die("le domaine source et le domaine cible portent le même nom : reprise refusée")
    if mode == "apply":
        mp["source"] = plan["domainDn"]
    r = Run(target, plan, mp, mode == "apply")
    try:
        r.run(mapdir)
    finally:
        r.save_map(mapdir)
    if mode == "preview":
        _write_json(pv_path, {"sha256": digest, "at": int(time.time())})
    elif os.path.exists(pv_path):
        os.unlink(pv_path)      # NOSONAR : dossier confiné. Une application consomme l'aperçu : la suivante en exige un nouveau
    return {"at": int(time.time()), "mode": mode, "sha256": digest, "source": plan["realm"], "target": target.realm, "planAt": plan["at"],
            "objects": {"ous": len(plan["ous"]), "groups": len(plan["groups"]), "users": len(plan["users"])},
            "counts": r.counts, "items": r.items, "mapped": len(mp["objects"])}


# ---- B5.1 : comptes repris ----
PW_OK = re.compile(r"^[\x21-\x7e]{12,128}$")
UAC_DISABLE = 0x0002


def _mapped_users(target, mp, attrs):
    out = {}
    for sid, g in mp["objects"].items():
        cur = target.by_guid(g, ["objectClass"] + attrs)
        if cur is None:
            continue
        cls = {str(c).lower() for c in cur["objectClass"]}
        if "user" in cls and "computer" not in cls:
            out[sid] = cur
    return out


def _first(cur, k):
    return str(cur[k][0]) if k in cur and len(cur[k]) else ""


def accounts(conf, mapdir):
    conf, mapdir = H.confined(conf), H.confined(mapdir)
    mp = load_map(mapdir)
    t = Target(conf)
    rows = []
    for sid, cur in _mapped_users(t, mp, ["sAMAccountName", "userPrincipalName", "mail", "displayName", "userAccountControl", "pwdLastSet", "lastLogonTimestamp", "objectSid"]).items():
        uac = int(_first(cur, "userAccountControl") or 0)
        last = int(_first(cur, "lastLogonTimestamp") or 0)
        rows.append({"id": sid, "sid": _sid(cur), "sam": _first(cur, "sAMAccountName"), "upn": _first(cur, "userPrincipalName"), "mail": _first(cur, "mail"),
                     "name": _first(cur, "displayName"), "enabled": not (uac & UAC_DISABLE), "mustChange": _first(cur, "pwdLastSet") == "0",
                     # lastLogonTimestamp : intervalles de 100 ns depuis 1601 → secondes Unix (0 = jamais)
                     "lastLogon": int(last / 10_000_000 - 11_644_473_600) if last > 0 else 0})
    rows.sort(key=lambda r: r["sam"].lower())
    return {"realm": t.realm, "netbios": t.netbios, "accounts": rows}


def _sid(cur):
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack
    return str(ndr_unpack(security.dom_sid, cur["objectSid"][0])) if "objectSid" in cur else ""


# ---- B5.2 : comptes d'ordinateur préparés pour la jonction (mot de passe à usage unique) ----
NB_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$")
UAC_WORKSTATION = 0x1000


def _computers_entry(mp):
    c = mp.setdefault("computers", {})
    if not isinstance(c, dict):
        die("table de correspondance illisible")
    return c


def computers(conf, mapdir):
    conf, mapdir = H.confined(conf), H.confined(mapdir)
    mp = load_map(mapdir)
    t = Target(conf)
    rows = []
    for sid, e in _computers_entry(mp).items():
        cur = t.by_guid(e.get("guid", ""), ["sAMAccountName", "dNSHostName", "pwdLastSet", "lastLogonTimestamp", "operatingSystem", "userAccountControl"]) if e.get("guid") else None
        if cur is None:
            rows.append({"id": sid, "sam": e.get("sam", ""), "present": False, "joined": False, "stagedAt": e.get("at", 0)})
            continue
        last = int(_first(cur, "lastLogonTimestamp") or 0)
        rows.append({"id": sid, "sam": _first(cur, "sAMAccountName").rstrip("$"), "dns": _first(cur, "dNSHostName"), "present": True,
                     # joint : le poste a changé lui-même le mot de passe à usage unique (pwdLastSet différent de celui de la préparation)
                     "joined": _first(cur, "pwdLastSet") != str(e.get("pwdLastSet", "")), "os": _first(cur, "operatingSystem"),
                     "lastLogon": int(last / 10_000_000 - 11_644_473_600) if last > 0 else 0, "stagedAt": e.get("at", 0)})
    rows.sort(key=lambda r: r["sam"].lower())
    return {"realm": t.realm, "netbios": t.netbios, "computers": rows}


def stage(conf, mapdir, path):
    conf, mapdir = H.confined(conf), H.confined(mapdir)
    d = _read_secret(path)
    if not isinstance(d, dict) or set(d) != {"computers"} or not isinstance(d["computers"], list) or not 0 < len(d["computers"]) <= 1000:
        die("liste des postes invalide")
    items = []
    for c in d["computers"]:
        if not isinstance(c, dict) or set(c) != {"id", "sam", "parent", "password"} or not isinstance(c["id"], str) or not ID.match(c["id"]) \
                or not isinstance(c["sam"], str) or not NB_NAME.match(c["sam"]) or not (c["parent"] is None or (isinstance(c["parent"], str) and ID.match(c["parent"]))) \
                or not isinstance(c["password"], str) or not PW_OK.match(c["password"]):
            die("liste des postes invalide")
        items.append(c)
    if len({c["id"] for c in items}) != len(items) or len({c["sam"].lower() for c in items}) != len(items):
        die("poste en double")
    mp = load_map(mapdir)
    if not mp.get("source"):
        die("aucune reprise appliquée : les postes rejoignent un domaine où leurs utilisateurs ont été repris")
    comps = _computers_entry(mp)
    t = Target(conf)
    ldb = t.ldb
    results = []
    try:
        for c in items:
            sam = c["sam"].upper()
            fqdn = "%s.%s" % (c["sam"].lower(), t.realm)
            e = comps.get(c["id"])
            cur = t.by_guid(e["guid"], ["sAMAccountName", "pwdLastSet", "userAccountControl", "objectClass"]) if e and e.get("guid") else None
            if cur is not None and _first(cur, "pwdLastSet") != str(e.get("pwdLastSet", "")):
                results.append({"id": c["id"], "sam": sam, "ok": False, "error": "already_joined"})
                continue
            if cur is None:
                owner = t.owner_of("sAMAccountName", sam + "$")
                if owner:   # jamais un compte d'ordinateur qu'Ipnoria n'a pas préparé
                    results.append({"id": c["id"], "sam": sam, "ok": False, "error": "conflict"})
                    continue
                parent = t.users_dn.replace("CN=Users,", "CN=Computers,", 1)
                pg = mp["objects"].get(c["parent"]) if c["parent"] else None
                if pg:
                    po = t.by_guid(pg, ["objectClass"])
                    if po is not None and "organizationalUnit" in {str(x) for x in po["objectClass"]}:
                        parent = str(po.dn)
                dn = t.child(parent, "CN", sam)
                try:
                    t.db.transaction_start()
                    try:
                        t.db.add({"dn": dn, "objectClass": "computer", "sAMAccountName": sam + "$", "userAccountControl": str(UAC_WORKSTATION),
                                  "dNSHostName": fqdn, "servicePrincipalName": ["HOST/%s" % sam, "HOST/%s" % fqdn, "RestrictedKrbHost/%s" % sam, "RestrictedKrbHost/%s" % fqdn]})
                        _set_machine_pw(t, dn, c["password"])
                        r = t.db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["objectGUID", "pwdLastSet"])
                        t.db.transaction_commit()
                    except Exception:
                        t.db.transaction_cancel()
                        raise
                except ldb.LdbError as ex:
                    results.append({"id": c["id"], "sam": sam, "ok": False, "error": "ldb", "detail": str(ex.args[1] if len(ex.args) > 1 else ex)[:200]})
                    continue
                comps[c["id"]] = {"guid": t.guid_of(r[0]), "sam": sam, "at": int(time.time()), "pwdLastSet": _first(r[0], "pwdLastSet")}
                results.append({"id": c["id"], "sam": sam, "ok": True, "created": True, "dn": dn})
            else:
                try:   # préparé mais pas encore joint : nouveau mot de passe à usage unique (le précédent ne vaut plus)
                    _set_machine_pw(t, str(cur.dn), c["password"], enable=int(_first(cur, "userAccountControl") or 0))
                except ldb.LdbError as ex:
                    results.append({"id": c["id"], "sam": sam, "ok": False, "error": "ldb", "detail": str(ex.args[1] if len(ex.args) > 1 else ex)[:200]})
                    continue
                r = t.by_guid(e["guid"], ["pwdLastSet"])
                e.update(at=int(time.time()), pwdLastSet=_first(r, "pwdLastSet"))
                results.append({"id": c["id"], "sam": sam, "ok": True, "created": False, "dn": str(cur.dn)})
    finally:
        _write_json(os.path.join(mapdir, "map.json"), mp)
    out = computers(conf, mapdir)
    out["results"] = results
    return out


def _set_machine_pw(t, dn, pw, enable=None):
    ldb = t.ldb
    m = ldb.Message()
    m.dn = ldb.Dn(t.db, dn)
    m["unicodePwd"] = ldb.MessageElement(('"%s"' % pw).encode("utf-16-le"), ldb.FLAG_MOD_REPLACE, "unicodePwd")
    if enable is not None:
        m["userAccountControl"] = ldb.MessageElement(str((enable & ~UAC_DISABLE) | UAC_WORKSTATION), ldb.FLAG_MOD_REPLACE, "userAccountControl")
    t.db.modify(m)


def _read_secret(path):
    data = H.read_small(path, 4 * 1024 * 1024)
    try:
        d = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        die("liste des comptes illisible")
    return d


def change(mode, conf, mapdir, path):
    conf, mapdir = H.confined(conf), H.confined(mapdir)
    d = _read_secret(path)
    if mode == "activate":
        if not isinstance(d, dict) or set(d) != {"users"} or not isinstance(d["users"], list) or not 0 < len(d["users"]) <= MAX_OBJECTS:
            die("liste des comptes à activer invalide")
        items = []
        for u in d["users"]:
            if not isinstance(u, dict) or set(u) != {"id", "password"} or not isinstance(u["id"], str) or not ID.match(u["id"]) or not isinstance(u["password"], str):
                die("liste des comptes à activer invalide")
            items.append((u["id"], u["password"]))
    else:
        if not isinstance(d, dict) or set(d) != {"ids"} or not isinstance(d["ids"], list) or not 0 < len(d["ids"]) <= MAX_OBJECTS \
                or any(not isinstance(i, str) or not ID.match(i) for i in d["ids"]):
            die("liste des comptes à désactiver invalide")
        items = [(i, None) for i in d["ids"]]
    if len({i for i, _ in items}) != len(items):
        die("compte en double")
    mp = load_map(mapdir)
    t = Target(conf)
    ldb = t.ldb
    users = _mapped_users(t, mp, ["sAMAccountName", "userAccountControl", "displayName"])
    results = []
    for sid, pw in items:
        cur = users.get(sid)
        if cur is None:       # jamais un compte que la reprise n'a pas créé (ni Administrator, ni un compte ajouté à la main)
            results.append({"id": sid, "ok": False, "error": "not_imported"})
            continue
        sam = _first(cur, "sAMAccountName")
        uac = int(_first(cur, "userAccountControl") or 0)
        m = ldb.Message()
        m.dn = cur.dn
        if mode == "activate":
            low = pw.lower()
            if not PW_OK.match(pw) or (len(sam) >= 3 and sam.lower() in low):
                results.append({"id": sid, "sam": sam, "ok": False, "error": "bad_password"})
                continue
            m["unicodePwd"] = ldb.MessageElement(('"%s"' % pw).encode("utf-16-le"), ldb.FLAG_MOD_REPLACE, "unicodePwd")
            m["pwdLastSet"] = ldb.MessageElement("0", ldb.FLAG_MOD_REPLACE, "pwdLastSet")
            m["userAccountControl"] = ldb.MessageElement(str(uac & ~UAC_DISABLE), ldb.FLAG_MOD_REPLACE, "userAccountControl")
        else:
            m["userAccountControl"] = ldb.MessageElement(str(uac | UAC_DISABLE), ldb.FLAG_MOD_REPLACE, "userAccountControl")
        try:
            t.db.modify(m)
        except ldb.LdbError as e:
            # le message de Samba peut citer la règle de complexité, jamais le mot de passe
            results.append({"id": sid, "sam": sam, "ok": False, "error": "ldb", "detail": str(e.args[1] if len(e.args) > 1 else e)[:200]})
            continue
        results.append({"id": sid, "sam": sam, "ok": True})
    out = accounts(conf, mapdir)
    out["results"] = results
    return out


def main():
    a = sys.argv[1:]
    if not a:
        die("usage : preview|apply|check …", 2)
    cmd, a = a[0], a[1:]
    if cmd == "check" and len(a) == 1:
        digest, plan = read_plan(a[0])
        print(json.dumps({"sha256": digest, "ous": len(plan["ous"]), "groups": len(plan["groups"]), "users": len(plan["users"])}))
    elif cmd == "preview" and len(a) == 3:
        print(json.dumps(run("preview", *a), ensure_ascii=False))
    elif cmd == "apply" and len(a) == 4:
        if not re.fullmatch(r"[0-9a-f]{64}", a[3]):
            die("empreinte invalide")
        print(json.dumps(run("apply", a[0], a[1], a[2], a[3]), ensure_ascii=False))
    elif cmd == "accounts" and len(a) == 2:
        print(json.dumps(accounts(*a), ensure_ascii=False))
    elif cmd in ("activate", "deactivate") and len(a) == 3:
        print(json.dumps(change(cmd, *a), ensure_ascii=False))
    elif cmd == "computers" and len(a) == 2:
        print(json.dumps(computers(*a), ensure_ascii=False))
    elif cmd == "stage" and len(a) == 3:
        print(json.dumps(stage(*a), ensure_ascii=False))
    else:
        die("usage : preview|apply|check|accounts|activate|deactivate|computers|stage …", 2)


if __name__ == "__main__":
    main()
