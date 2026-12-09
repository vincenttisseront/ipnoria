#!/usr/bin/env python3
"""Aides de ddibuntu-samba (contrôleur de domaine Samba AD hébergé, itération B2.0).

Tout ce qui vient de la console est traité ici comme hostile : chaque champ de la demande est revalidé (forme, longueur, valeurs
réservées), les fichiers déposés sont relus avec O_NOFOLLOW et une taille plafonnée, et rien de la console n'est jamais recopié tel
quel dans la configuration : smb.conf est écrit par ce script à partir des seules valeurs validées.

Le mot de passe de l'administrateur du domaine ne passe JAMAIS par une ligne de commande (il serait visible dans la liste des
processus) : « provision » appelle samba-tool DANS ce processus, avec le mot de passe lu dans le fichier déposé.

Sous-commandes :
  check-provision FICHIER        valide provision.json ; sortie = JSON normalisé (rien si invalide, motif sur stderr, code 1)
  check-nets FICHIER             valide nets.json (réseaux clients du contrôleur) ; sortie = réseaux séparés par des virgules
  check-password FICHIER [JSON]  valide le mot de passe déposé (longueur, complexité de Samba, pas de nom du domaine)
  check-confirm FICHIER ROYAUME  la confirmation de désinstallation porte-t-elle le bon nom de domaine ?
  render-conf META SDIR RUNDIR LOGDIR FORWARDER   écrit smb.conf sur la sortie standard
  provision META PWFILE SDIR RUNDIR LOGDIR FORWARDER   crée le domaine (samba-tool domain provision, en processus)
  directory CONF                 niveaux fonctionnels, schéma, rôles FSMO et contrôleurs lus dans la base locale (JSON)
  listen-excluded OPTIONS ADRESSE   le named.conf.options déployé exclut-il cette adresse de « listen-on » ? (code 0 = oui)
  check-secret FICHIER           (B2.1) mot de passe d'un compte existant : 1 à 128 caractères, sans caractère de contrôle
  check-join FICHIER             (B2.1) valide join.json (contrôleur qui rejoint un domaine existant) ; sortie = JSON normalisé
  join META PWFILE SDIR RUNDIR LOGDIR FORWARDER   (B2.1) joint ce nœud au domaine comme contrôleur (samba-tool domain join, en processus)
  demote CONF PWFILE SERVEUR     (B2.1) retire ce contrôleur du domaine (après une jonction dont le démarrage a échoué)
  fsmo-transfer CONF PWFILE ADRESSE   (B2.1) transfère les sept rôles FSMO vers ce contrôleur
  roles-plan CONF ÉTAT leader|other SÉJOUR GRÂCE   (B3c) que faire des rôles FSMO : le maître du cluster les reprend (JSON)
  roles-apply CONF transfer|seize RÔLES   (B3c) transfert ou saisie par la base locale (aucun mot de passe)
  peers CONF                     (B2.1) contrôleurs du domaine lus dans la base locale : nom, FQDN, GUID, adresses (JSON)
  render-krb5 META PEERS         (B2.1) krb5.conf propre au contrôleur (KDC nommés : aucune recherche DNS)
  hosts-sync FICHIER PEERS ROYAUME [META]   (B2.1) réécrit le bloc géré de /etc/hosts (noms des contrôleurs et leurs noms GUID._msdcs)
  replication CONF               (B2.1) état de réplication entrant par partition (samba-tool drs showrepl, compte machine)
  replicate-all CONF PAIR         (B2.1) réplique chaque partition dans les deux sens avec le pair (compte machine) : crée les références
                                 « repsTo » sans lesquelles aucune notification de changement ne part (vu au labo : 2 à 4 s ensuite)
  kcc CONF [SERVEUR]             (B2.1) contrôle de cohérence (KCC) du contrôleur local ou d'un pair, compte machine
"""
import io
import ipaddress
import json
import os
import re
import sys

MAX_FILE = 16384
LEVELS = ("2016",)                      # B2.0 : un seul niveau proposé (celui d'un domaine Windows Server 2016 à 2022)
RESERVED_NETBIOS = {"ANONYMOUS", "AUTHENTICATED", "BATCH", "BUILTIN", "DIALUP", "DOMAIN", "ENTERPRISE", "INTERACTIVE", "INTERNET", "LOCAL",
                    "LOCALHOST", "NETWORK", "NULL", "PROXY", "RESTRICTED", "SELF", "SERVER", "SERVICE", "SYSTEM", "USERS", "WORLD", "WORKGROUP"}
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
NETBIOS = re.compile(r"^[A-Z][A-Z0-9-]{0,14}$")
DCNAME = re.compile(r"^[a-z][a-z0-9-]{0,14}$")


def die(msg, code=1):
    sys.stderr.write("samba-helper: %s\n" % msg)
    sys.exit(code)


# Dossiers où ce script lit (dépôts de la console, domaine, configuration de BIND) : un chemin hors de ces dossiers est refusé, même si
# c'est root qui le passe. Les tests désignent leurs propres dossiers par DDI_SAMBA_HELPER_ROOTS (liste séparée par « : »).
DEFAULT_ROOTS = "/var/lib/ddibuntu:/run/ddibuntu:/etc/bind"


def confined(path):
    """Chemin absolu résolu (dossier parent sans lien symbolique) situé dans un dossier autorisé, sinon refus."""
    roots = [os.path.realpath(r) for r in os.environ.get("DDI_SAMBA_HELPER_ROOTS", DEFAULT_ROOTS).split(":") if r.startswith("/")]
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        die("chemin refusé : absolu attendu")
    full = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    # fichiers isolés autorisés en plus des dossiers : /etc/hosts (bloc géré des noms des contrôleurs)
    if full in [os.path.realpath(f) for f in os.environ.get("DDI_SAMBA_HELPER_FILES", "/etc/hosts").split(":") if f.startswith("/")]:
        return full
    for r in roots:
        if os.path.commonpath([r, full]) == r and full != r:
            return full
    die("chemin refusé : hors des dossiers d'Ipnoria (%s)" % os.path.basename(path))


def read_small(path, limit=MAX_FILE):
    """Lit un fichier déposé sans suivre de lien symbolique, taille plafonnée, dans un dossier autorisé seulement."""
    safe = confined(path)
    try:
        fd = os.open(safe, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))   # NOSONAR : chemin confiné par confined() aux dossiers d'Ipnoria, sans lien symbolique final
    except OSError as e:
        die("fichier illisible ou lien symbolique : %s (%s)" % (os.path.basename(path), e.strerror))
    try:
        st = os.fstat(fd)
        if not (st.st_mode & 0o170000 == 0o100000):
            die("pas un fichier ordinaire : %s" % os.path.basename(path))
        if st.st_size > limit:
            die("fichier trop volumineux : %s" % os.path.basename(path))
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        die("fichier trop volumineux : %s" % os.path.basename(path))
    return data


def load_json(path):
    try:
        d = json.loads(read_small(path).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        die("JSON invalide : %s" % os.path.basename(path))
    if not isinstance(d, dict):
        die("objet JSON attendu : %s" % os.path.basename(path))
    return d


# ---- Validation (mêmes règles que la console : webui/server/utils/samba.ts) ----
def norm_realm(v):
    if not isinstance(v, str):
        return None
    r = v.strip().lower().rstrip(".")
    if not (3 <= len(r) <= 200) or "." not in r:
        return None
    labels = r.split(".")
    if len(labels) > 10 or any(not LABEL.match(x) for x in labels) or labels[-1].isdigit():
        return None
    return r


def norm_netbios(v):
    if not isinstance(v, str):
        return None
    n = v.strip().upper()
    if not NETBIOS.match(n) or n in RESERVED_NETBIOS or n.endswith("-"):
        return None
    return n


def norm_dcname(v):
    if not isinstance(v, str):
        return None
    n = v.strip().lower()
    if not DCNAME.match(n) or n.endswith("-") or n.upper() in RESERVED_NETBIOS:
        return None
    return n


def norm_address(v):
    """Adresse IPv4 unicast d'un hôte : ni bouclage, ni lien local, ni multidiffusion, ni réservée, ni non spécifiée."""
    if not isinstance(v, str) or len(v) > 15:
        return None
    try:
        a = ipaddress.IPv4Address(v.strip())
    except ValueError:
        return None
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved or str(a) == "255.255.255.255":
        return None
    return str(a)


def norm_nets(v):
    if not isinstance(v, list) or not (1 <= len(v) <= 50):
        return None
    out = []
    for x in v:
        if not isinstance(x, str) or len(x) > 18:
            return None
        try:
            n = ipaddress.IPv4Network(x.strip(), strict=False)
        except ValueError:
            return None
        if n.prefixlen < 8 or n.network_address.is_loopback or n.network_address.is_multicast or n.network_address.is_unspecified:
            return None
        if str(n) not in out:
            out.append(str(n))
    return out


def check_provision(path):
    d = load_json(path)
    allowed = {"realm", "netbios", "dc", "address", "nets", "level"}
    extra = set(d) - allowed
    if extra:
        die("champ inattendu : %s" % sorted(extra)[0])
    return _validate(d)


def _validate(d):
    realm, netbios, dc = norm_realm(d.get("realm")), norm_netbios(d.get("netbios")), norm_dcname(d.get("dc"))
    address, nets = norm_address(d.get("address")), norm_nets(d.get("nets"))
    level = d.get("level", "2016")
    if realm is None:
        die("nom de domaine DNS invalide")
    if netbios is None:
        die("nom NetBIOS du domaine invalide (1 à 15 caractères, lettres, chiffres et tirets, commence par une lettre)")
    if dc is None:
        die("nom du contrôleur invalide (1 à 15 caractères, lettres minuscules, chiffres et tirets)")
    if dc.upper() == netbios:
        die("le nom du contrôleur doit différer du nom NetBIOS du domaine")
    if address is None:
        die("adresse du contrôleur invalide (IPv4 unicast attendue)")
    if nets is None:
        die("réseaux clients invalides (1 à 50 réseaux IPv4, /8 au plus large)")
    if level not in LEVELS:
        die("niveau fonctionnel non proposé")
    return {"realm": realm, "netbios": netbios, "dc": dc, "address": address, "nets": nets, "level": level}


# B2.2 : compte d'administration du domaine (rejoindre un domaine existant, où « Administrator » peut avoir été renommé) ; nom de compte seul
ACCOUNT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")


def account_of(conf):
    """Compte d'administration du domaine noté à la jonction (métadonnées du contrôleur, à côté de smb.conf) ; « Administrator » sinon."""
    try:
        d = json.loads(read_small(os.path.join(os.path.dirname(confined(conf)), "ipnoria-samba.json")).decode("utf-8"))
        a = d.get("account") if isinstance(d, dict) else None
    except (OSError, ValueError, SystemExit):
        a = None
    return a if isinstance(a, str) and ACCOUNT.match(a) else "Administrator"


def check_join(path):
    d = load_json(path)
    allowed = {"realm", "netbios", "dc", "address", "nets", "level", "server", "account"}
    extra = set(d) - allowed
    if extra:
        die("champ inattendu : %s" % sorted(extra)[0])
    base = {k: d.get(k) for k in ("realm", "netbios", "dc", "address", "nets", "level") if k in d}
    tmp = dict(base)
    meta = _validate(tmp)
    server = norm_address(d.get("server"))
    if server is None:
        die("adresse du contrôleur existant invalide")
    if server == meta["address"]:
        die("le contrôleur existant et celui qui rejoint ont la même adresse")
    meta["server"] = server
    account = d.get("account", "Administrator")
    if not isinstance(account, str) or not ACCOUNT.match(account):
        die("compte d'administration du domaine invalide")
    meta["account"] = account
    return meta


def check_nets(path):
    d = load_json(path)
    if set(d) != {"nets"}:
        die("seul le champ « nets » est attendu")
    nets = norm_nets(d.get("nets"))
    if nets is None:
        die("réseaux clients invalides (1 à 50 réseaux IPv4, /8 au plus large)")
    return nets


def check_password(path, meta=None):
    raw = read_small(path, 1024)
    try:
        pw = raw.decode("utf-8")
    except UnicodeDecodeError:
        die("mot de passe : UTF-8 attendu")
    if pw.endswith("\n"):
        pw = pw[:-1]
    if not (12 <= len(pw) <= 128):
        die("mot de passe : 12 à 128 caractères")
    if any(ord(c) < 32 or ord(c) == 127 for c in pw):
        die("mot de passe : caractère de contrôle refusé")
    classes = sum([any(c.islower() for c in pw), any(c.isupper() for c in pw), any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)])
    if classes < 3:
        die("mot de passe : au moins trois catégories parmi minuscules, majuscules, chiffres et symboles")
    low = pw.lower()
    banned = ["administrator", "administrateur"]
    if meta:
        banned += [meta["netbios"].lower(), meta["dc"]] + [x for x in meta["realm"].split(".") if len(x) >= 4]
    for b in banned:
        if b and b in low:
            die("mot de passe : ne doit contenir ni le nom du compte, ni celui du domaine ou du contrôleur")
    return pw


# ---- smb.conf : écrit ici, jamais repris de la console ----
def render_conf(meta, sdir, rundir, logdir, forwarder):
    for p in (sdir, rundir, logdir):
        if not p.startswith("/") or any(c in p for c in "\n\r\\\"';#") or "/../" in p + "/":
            die("chemin refusé : %r" % p)
    fwd = norm_address(forwarder) if forwarder else None
    realm = meta["realm"]
    lines = [
        "# Généré par ddibuntu-samba (Ipnoria) — ne pas modifier à la main : réécrit à chaque provisionnement.",
        "[global]",
        "\tnetbios name = %s" % meta["dc"].upper(),
        "\trealm = %s" % realm.upper(),
        "\tworkgroup = %s" % meta["netbios"],
        "\tserver role = active directory domain controller",
        "\tad dc functional level = %s" % meta["level"],
        # adresses LISTÉES : « interfaces = lo » couvrirait toutes les adresses de lo, y compris celles d'autres services (vu au labo)
        "\tinterfaces = %s" % meta["address"],
        "\tbind interfaces only = yes",
        "\tprivate dir = %s/private" % sdir,
        "\tstate directory = %s/state" % sdir,
        "\tcache directory = %s/cache" % sdir,
        "\tlock directory = %s" % sdir,
        "\tbinddns dir = %s/bind-dns" % sdir,
        # pid et sockets dans un dossier propre (le contrôleur du paquet est masqué)
        "\tpid directory = %s" % rundir,
        "\tncalrpc dir = %s/ncalrpc" % rundir,
        "\tlog file = %s/samba.log" % logdir,
        "\tmax log size = 10000",
        "\tidmap_ldb:use rfc2307 = yes",
        # heure signée (MS-SNTP) : chrony fait signer ses réponses par Samba avec la clé du compte machine du poste (sans quoi Windows
        # refuse l'heure du contrôleur) ; dossier root:_chrony 0750 créé par ddibuntu-samba
        "\tntp signd socket directory = %s/ntp_signd" % sdir,
        # PEAP-MSCHAPv2 (RADIUS de ce nœud par ntlm_auth, ou RADIUS / NPS d'ailleurs par NETLOGON) : MSCHAPv2 accepté, NTLMv1 toujours refusé
        # (valeur par défaut d'un contrôleur : ntlmv2-only, qui refuse MSCHAPv2 ; vu au labo : « logon invalide » avec le bon mot de passe)
        "\tntlm auth = mschapv2-and-ntlmv2-only",
        "\ttls enabled = yes",
        # enregistrements DNS du contrôleur publiés par RPC auprès de lui-même : par défaut samba_dnsupdate cherche le serveur primaire de la
        # zone par le résolveur de l'appliance, qui ne connaît pas le domaine, et échoue sans bruit (vu au labo sur le second contrôleur)
        "\tdns update command = /usr/sbin/samba_dnsupdate --use-samba-tool --rpc-server-ip=%s" % meta["address"],
    ]
    if fwd:
        lines.append("\tdns forwarder = %s" % fwd)
    # PAS de « winbindd socket directory » : l'option ne déplace que le socket du serveur ; les clients de libwbclient (smbd compris) le
    # cherchent toujours au chemin compilé (/run/samba/winbindd). Déplacé, toute session SMB échoue (NT_STATUS_INTERNAL_ERROR : GPO et
    # scripts illisibles par les postes ; vu au labo). Seul un banc qui fait tourner deux contrôleurs sur une machine en donne un à l'un d'eux.
    wbdir = os.environ.get("DDI_SAMBA_TEST_WINBIND_DIR", "")
    if wbdir:
        if not wbdir.startswith("/") or any(c in wbdir for c in "\n\r\\\"';#") or "/../" in wbdir + "/":
            die("chemin refusé : %r" % wbdir)
        lines.append("\twinbindd socket directory = %s" % wbdir)
    lines += [
        "",
        "[sysvol]",
        "\tpath = %s/state/sysvol" % sdir,
        "\tread only = No",
        "",
        "[netlogon]",
        "\tpath = %s/state/sysvol/%s/scripts" % (sdir, realm),
        "\tread only = No",
        "",
    ]
    return "\n".join(lines)


def samba_tool(args):
    """samba-tool dans CE processus : les arguments (dont le mot de passe) n'apparaissent dans aucune liste de processus.
    Sorties capturées au niveau des descripteurs 1 et 2 : samba-tool et la journalisation de Samba écrivent sur les descripteurs d'origine,
    pas sur sys.stdout remplacé (vu au labo : la sortie JSON de « drs showrepl » échappait à la capture)."""
    import signal
    import tempfile
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    from samba.netcmd.main import samba_tool as st
    sys.stdout.flush()
    sys.stderr.flush()
    saved = os.dup(1), os.dup(2)
    with tempfile.TemporaryFile() as fo, tempfile.TemporaryFile() as fe:
        os.dup2(fo.fileno(), 1)
        os.dup2(fe.fileno(), 2)
        try:
            try:
                rc = st(*args)
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
            except Exception as e:      # samba-tool lève parfois au lieu de rendre un code
                sys.stderr.write("%s: %s\n" % (type(e).__name__, e))
                rc = 1
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
            os.close(saved[0])
            os.close(saved[1])
        fo.seek(0)
        fe.seek(0)
        out = fo.read().decode("utf-8", "replace")
        err = fe.read().decode("utf-8", "replace")
    return rc or 0, out, err


def _wb_opt():
    """Socket de winbindd : chemin compilé, sauf sur un banc à deux contrôleurs par machine (voir render_conf)."""
    d = os.environ.get("DDI_SAMBA_TEST_WINBIND_DIR", "")
    return ["--option=winbindd socket directory = " + d] if d.startswith("/") and "\n" not in d else []


def provision(meta, pw, sdir, rundir, logdir, forwarder):
    args = ["domain", "provision", "--targetdir=" + sdir, "--realm=" + meta["realm"].upper(), "--domain=" + meta["netbios"],
            "--server-role=dc", "--dns-backend=SAMBA_INTERNAL", "--host-name=" + meta["dc"], "--host-ip=" + meta["address"],
            "--function-level=" + meta["level"], "--use-rfc2307", "--adminpass=" + pw,
            "--option=ad dc functional level = " + meta["level"], "--option=interfaces = " + meta["address"],
            "--option=bind interfaces only = yes", "--option=pid directory = " + rundir,
            "--option=ncalrpc dir = %s/ncalrpc" % rundir] + _wb_opt()
    if forwarder:
        args.append("--option=dns forwarder = " + forwarder)
    rc, out, err = samba_tool(args)
    text = (out + err).replace(pw, "***")
    # dernières lignes seulement, sans le mot de passe : le reste va au journal de root
    tail = [l for l in text.splitlines() if l.strip()][-8:]
    sys.stdout.write("\n".join(tail) + "\n")
    return rc


def join(meta, pw, sdir, rundir, logdir, forwarder):
    args = ["domain", "join", meta["realm"], "DC", "--server=" + meta["server"], "--username=" + meta.get("account", "Administrator"), "--password=" + pw,
            "--targetdir=" + sdir, "--option=netbios name = " + meta["dc"].upper(), "--option=ad dc functional level = " + meta["level"],
            "--option=interfaces = " + meta["address"], "--option=bind interfaces only = yes", "--option=pid directory = " + rundir,
            "--option=ncalrpc dir = %s/ncalrpc" % rundir, "--dns-backend=SAMBA_INTERNAL"] + _wb_opt()
    if forwarder:
        args.append("--option=dns forwarder = " + forwarder)
    rc, out, err = samba_tool(args)
    tail = [l for l in (out + err).replace(pw, "***").splitlines() if l.strip()][-8:]
    sys.stdout.write("\n".join(tail) + "\n")
    return rc


def demote(conf, pw, server):
    rc, out, err = samba_tool(["domain", "demote", "-s", conf, "--server=" + server, "--username=" + account_of(conf), "--password=" + pw])
    sys.stdout.write("\n".join([l for l in (out + err).replace(pw, "***").splitlines() if l.strip()][-4:]) + "\n")
    return rc


def fsmo_transfer(conf, pw, address):
    # NOSONAR : samba-tool s'authentifie en SASL GSS-SPNEGO avec signature et chiffrement du canal (aucune liaison simple en clair, que le contrôleur
    # refuse d'ailleurs), vers l'adresse du contrôleur LOCAL : le trafic ne quitte pas la machine
    rc, out, err = samba_tool(["fsmo", "transfer", "--role=all", "-s", conf, "-H", "ldap://" + address, "--username=" + account_of(conf), "--password=" + pw])  # NOSONAR : voir ci-dessus
    sys.stdout.write("\n".join([l for l in (out + err).replace(pw, "***").splitlines() if l.strip()][-8:]) + "\n")
    return rc


DEADNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$")


def remove_dead(conf, path):
    """Retire de l'annuaire LOCAL toutes les références à un contrôleur disparu (le dernier contrôleur Windows, rétrogradé de force ou
    éteint pour de bon), puis répare les références croisées entre partitions. Base locale ouverte par root : aucun compte ni mot de passe ;
    les suppressions se répliquent vers les autres contrôleurs. Refus : nom inconnu de l'annuaire, ce contrôleur lui-même, ou contrôleur qui
    détient encore un rôle (les transférer d'abord, tant qu'il répond)."""
    d = load_json(path)
    if set(d) != {"name"} or not isinstance(d["name"], str) or not DEADNAME.match(d["name"]):
        die("nom du contrôleur à retirer invalide")
    name = d["name"].upper()
    info = directory(conf)
    if name == info["me"]:
        die("%s est ce contrôleur lui-même : utiliser la désinstallation" % name)
    if name not in [x.upper() for x in info["dcs"]]:
        die("%s n'est pas un contrôleur de ce domaine (annuaire local)" % name)
    held = sorted(k for k, v in info["fsmo"].items() if isinstance(v, str) and v.upper() == name)
    if held:
        die("%s détient encore des rôles (%s) : les transférer vers un contrôleur d'Ipnoria avant de le retirer" % (name, ", ".join(held)))
    lp, db = _samdb(conf)
    url = os.path.join(lp.get("private dir"), "sam.ldb")
    rc, out, err = samba_tool(["domain", "demote", "--remove-other-dead-server=" + name, "-s", conf, "-H", url])
    if rc:
        die("retrait de %s refusé : %s" % (name, " ".join((err or out).strip().splitlines()[-2:])[:300]))
    def check(fix):
        args = ["dbcheck", "--cross-ncs", "-s", conf, "-H", url] + (["--fix", "--yes"] if fix else [])
        rc2, o, e = samba_tool(args)
        m = re.search(r"Checked (\d+) objects \((\d+) errors\)", o + e)
        return {"checked": int(m.group(1)) if m else None, "errors": int(m.group(2)) if m else None, "rc": rc2}
    fixed = check(True)
    after = check(False)
    left = [x.upper() for x in directory(conf)["dcs"]]
    print(json.dumps({"removed": name, "gone": name not in left, "dbcheck": {"fixed": fixed["errors"], "checked": after["checked"], "remaining": after["errors"]}}, sort_keys=True))
    return 0 if name not in left else 1


def _samdb(conf):
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB
    lp = LoadParm()
    lp.load(conf)
    return lp, SamDB(url=os.path.join(lp.get("private dir"), "sam.ldb"), session_info=system_session(), lp=lp)


def peers(conf):
    """Contrôleurs du domaine (objets nTDSDSA) avec leur nom DNS et leurs adresses A, lus dans la base locale (aucun réseau)."""
    import ldb
    import uuid
    from samba.dcerpc import dnsp
    from samba.ndr import ndr_unpack
    lp, db = _samdb(conf)
    base, cfg, realm = db.domain_dn(), str(db.get_config_basedn()), lp.get("realm").lower()
    out = []
    for m in db.search(base="CN=Sites," + cfg, scope=ldb.SCOPE_SUBTREE, expression="(objectClass=nTDSDSA)", attrs=["objectGUID"]):
        guid = str(uuid.UUID(bytes_le=bytes(m["objectGUID"][0])))
        srv = db.search(base=m.dn.parent(), scope=ldb.SCOPE_BASE, attrs=["dNSHostName", "cn"])[0]
        fqdn = str(srv["dNSHostName"][0]).lower() if "dNSHostName" in srv else ""
        host = fqdn.split(".")[0]
        addrs = []
        if host and LABEL.match(host):
            try:
                r = db.search(base="DC=%s,DC=%s,CN=MicrosoftDNS,DC=DomainDnsZones,%s" % (host, realm, base), scope=ldb.SCOPE_BASE, attrs=["dnsRecord"])
                for v in r[0].get("dnsRecord", []):
                    rec = ndr_unpack(dnsp.DnssrvRpcRecord, bytes(v))
                    if rec.wType == dnsp.DNS_TYPE_A and norm_address(str(rec.data)):
                        addrs.append(str(rec.data))
            except ldb.LdbError:
                pass
        if not fqdn.endswith("." + realm) or not DCNAME.match(host):
            continue      # nom inattendu : jamais écrit dans /etc/hosts
        out.append({"name": str(srv["cn"][0]).upper()[:15], "fqdn": fqdn, "guid": guid, "addresses": sorted(set(addrs))[:4]})
    return sorted(out, key=lambda x: x["name"])


def _peers_arg(path):
    raw = load_json(path)
    items = raw.get("peers") if isinstance(raw.get("peers"), list) else None
    if items is None:
        die("liste de contrôleurs attendue")
    ok = []
    for p in items[:16]:
        if not isinstance(p, dict):
            continue
        fqdn, guid = str(p.get("fqdn", "")), str(p.get("guid", ""))
        addrs = [a for a in p.get("addresses", []) if isinstance(a, str) and norm_address(a)]
        if norm_realm(fqdn) != fqdn or not re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", guid):
            continue
        ok.append({"fqdn": fqdn, "guid": guid, "addresses": addrs})
    return ok


def with_self(meta, peer_list, me_fqdn=None):
    """L'adresse du contrôleur local vient de sa description (sûre), même si son enregistrement A n'est pas encore dans le DNS du domaine."""
    me = (me_fqdn or "%s.%s" % (meta["dc"], meta["realm"])).lower()
    out = []
    for p in peer_list:
        if p["fqdn"] == me and meta["address"] not in p["addresses"]:
            p = dict(p, addresses=[meta["address"]] + p["addresses"])
        out.append(p)
    return out


def render_krb5(meta, peer_list):
    realm = meta["realm"].upper()
    kdcs = [meta["address"]] + [a for p in peer_list for a in p["addresses"] if a != meta["address"]]
    seen = []
    for k in kdcs:
        if k not in seen:
            seen.append(k)
    lines = ["# Généré par ddibuntu-samba (Ipnoria) : Kerberos du contrôleur de domaine (KRB5_CONFIG de ddibuntu-samba.service).",
             "# Les KDC sont nommés : le résolveur de l'appliance ne connaît pas les enregistrements SRV du domaine.",
             "[libdefaults]", "\tdefault_realm = %s" % realm, "\tdns_lookup_realm = false", "\tdns_lookup_kdc = false", "",
             "[realms]", "\t%s = {" % realm] + ["\t\tkdc = %s" % k for k in seen] + ["\t}", "", "[domain_realm]",
             "\t.%s = %s" % (meta["realm"], realm), "\t%s = %s" % (meta["realm"], realm), ""]
    return "\n".join(lines)


HOSTS_BEGIN = "# BEGIN ipnoria-samba (bloc géré par ddibuntu-samba : ne pas modifier)"
HOSTS_END = "# END ipnoria-samba"


def hosts_sync(path, peer_list, realm):
    """Réécrit le seul bloc géré de /etc/hosts ; le reste du fichier est conservé octet pour octet. Code 0 = inchangé, 3 = modifié."""
    try:
        cur = read_small(path, 1 << 20).decode("utf-8", "replace")
    except SystemExit:
        cur = ""
    keep, inside = [], False
    for l in cur.split("\n"):
        if l == HOSTS_BEGIN:
            inside = True
            continue
        if l == HOSTS_END:
            inside = False
            continue
        if not inside:
            keep.append(l)
    while keep and keep[-1] == "":
        keep.pop()
    block = []
    for p in peer_list:
        if not p["fqdn"].endswith("." + realm):
            continue
        for a in p["addresses"][:1]:
            block.append("%s\t%s %s %s._msdcs.%s" % (a, p["fqdn"], p["fqdn"].split(".")[0], p["guid"], realm))
    new = "\n".join(keep + ([HOSTS_BEGIN] + block + [HOSTS_END] if block else [])) + "\n"
    if new == cur:
        return 0
    full = confined(path)
    tmp = full + ".ipnoria-samba.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(new)
    st = os.stat(full) if os.path.exists(full) else None
    os.chmod(tmp, st.st_mode & 0o777 if st else 0o644)
    os.replace(tmp, full)
    return 3


def _local_address(conf):
    from samba.param import LoadParm
    lp = LoadParm()
    lp.load(conf)
    a = (lp.get("interfaces") or [""])
    a = a[0] if isinstance(a, list) else str(a).split()[0]
    return norm_address(a) or die("adresse du contrôleur introuvable dans smb.conf")


def replication(conf):
    """Voisins entrants par partition : échecs consécutifs, dernier succès, dernier essai, résultat (compte machine, aucun mot de passe).
    Le contrôleur est joint par SON ADRESSE (sans argument, samba-tool le cherche par son nom, inconnu du résolveur de l'appliance)."""
    rc, out, err = samba_tool(["drs", "showrepl", _local_address(conf), "--json", "-P", "-s", conf])
    if rc != 0:
        return {"ok": False, "error": (err or out).strip().splitlines()[-1][:200] if (err or out).strip() else "showrepl"}
    try:
        d = json.loads(out)
    except ValueError:
        return {"ok": False, "error": "réponse illisible"}
    parts = []
    for r in d.get("repsFrom", [])[:32]:
        parts.append({"nc": str(r.get("NC dn", ""))[:200], "peer": str(r.get("DSA objectGUID", ""))[:36], "failures": int(r.get("consecutive failures", 0) or 0),
                      "lastSuccess": str(r.get("last success", ""))[:64], "lastAttempt": str(r.get("last attempt time", ""))[:64], "result": str(r.get("last attempt message", ""))[:120]})
    return {"ok": True, "partitions": parts}


def replicate_all(conf, peer):
    lp, db = _samdb(conf)
    me = "%s.%s" % (lp.get("netbios name").lower(), lp.get("realm").lower())
    base = str(db.domain_dn())
    ncs = [base, str(db.get_config_basedn()), str(db.get_schema_basedn()), "DC=DomainDnsZones," + base, "DC=ForestDnsZones," + base]
    bad = 0
    for nc in ncs:
        for dst, src in ((me, peer), (peer, me)):
            rc, out, err = samba_tool(["drs", "replicate", dst, src, nc, "-P", "-s", conf])
            if rc != 0:
                bad += 1
                sys.stderr.write("%s ← %s %s : %s\n" % (dst, src, nc.split(",")[0], ((err or out).strip().splitlines() or ["?"])[-1][:160]))
    print("%d/%d réplications réussies" % (2 * len(ncs) - bad, 2 * len(ncs)))
    return 1 if bad else 0


def reps_to(conf):
    rc, out, err = samba_tool(["drs", "showrepl", _local_address(conf), "--json", "-P", "-s", conf])
    try:
        return len(json.loads(out).get("repsTo", [])) if rc == 0 else -1
    except ValueError:
        return -1


def kcc(conf, server=None):
    args = ["drs", "kcc", server or _local_address(conf), "-P", "-s", conf]
    rc, out, err = samba_tool(args)
    sys.stdout.write(((out + err).strip().splitlines() or [""])[-1][:200] + "\n")
    return rc


def directory(conf):
    """Lecture de la base locale (tdb) par root : aucun compte, aucun mot de passe."""
    import ldb
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB
    lp = LoadParm()
    lp.load(conf)
    db = SamDB(url=os.path.join(lp.get("private dir"), "sam.ldb"), session_info=system_session(), lp=lp)
    base = db.domain_dn()
    conf_dn = str(db.get_config_basedn())
    schema_dn = str(db.get_schema_basedn())

    def one(dn, attr, scope=ldb.SCOPE_BASE, expr=None):
        r = db.search(base=dn, scope=scope, expression=expr, attrs=[attr])
        return str(r[0][attr][0]) if len(r) and attr in r[0] else None

    def to_int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    def owner(dn):
        v = one(dn, "fSMORoleOwner")
        if not v:
            return None
        m = re.search(r"CN=NTDS Settings,CN=([^,]+),", v)
        return m.group(1) if m else None

    roles = {
        "pdc": owner(base), "rid": owner("CN=RID Manager$,CN=System," + base), "infrastructure": owner("CN=Infrastructure," + base),
        "schema": owner(schema_dn), "naming": owner("CN=Partitions," + conf_dn),
    }
    for nc, key in (("DC=DomainDnsZones," + base, "domaindns"), ("DC=ForestDnsZones," + base, "forestdns")):
        try:
            roles[key] = owner("CN=Infrastructure," + nc)
        except ldb.LdbError:
            roles[key] = None
    dcs = sorted(str(m["cn"][0]) for m in db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression="(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))", attrs=["cn"]))
    me = lp.get("netbios name").upper()
    dc_level = None
    ntds = db.search(base="CN=Sites," + conf_dn, scope=ldb.SCOPE_SUBTREE, expression="(&(objectClass=nTDSDSA)(distinguishedName=CN=NTDS Settings,CN=%s,*))" % me, attrs=["msDS-Behavior-Version"])
    if not len(ntds):
        ntds = [m for m in db.search(base="CN=Sites," + conf_dn, scope=ldb.SCOPE_SUBTREE, expression="(objectClass=nTDSDSA)", attrs=["msDS-Behavior-Version"]) if (",CN=%s," % me) in str(m.dn).upper()]
    if len(ntds) and "msDS-Behavior-Version" in ntds[0]:
        dc_level = to_int(ntds[0]["msDS-Behavior-Version"][0])
    users = len(db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression="(&(objectCategory=person)(objectClass=user))", attrs=["dn"]))
    computers = len(db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression="(objectClass=computer)", attrs=["dn"]))
    gpos = len(db.search(base="CN=Policies,CN=System," + base, scope=ldb.SCOPE_ONELEVEL, expression="(objectClass=groupPolicyContainer)", attrs=["dn"]))
    return {
        "domain_level": to_int(one(base, "msDS-Behavior-Version")),
        "forest_level": to_int(one("CN=Partitions," + conf_dn, "msDS-Behavior-Version")),
        "dc_level": dc_level,
        "schema": to_int(one(schema_dn, "objectVersion")),
        "fsmo": {k: v for k, v in roles.items()},
        "dcs": dcs[:32], "me": me, "users": users, "computers": computers, "gpos": gpos,
    }


# ---- Rôles qui suivent le maître du cluster (remplace ce que DFS-R ne fait pas) ----
ROLE_NAMES = ("pdc", "rid", "infrastructure", "schema", "naming", "domaindns", "forestdns")


def _tcp_up(addr, port=389, timeout=3.0):
    import socket
    try:
        with socket.create_connection((addr, port), timeout=timeout):
            return True
    except OSError:
        return False


def _save_json(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, sort_keys=True)
    os.replace(tmp, path)


def roles_plan(conf, statefile, leader, settle, grace, now=None):
    """Que faire des rôles FSMO d'un contrôleur dont le nœud est (ou non) le maître du cluster ?
    Le maître reprend les sept rôles tant que leur détenteur répond (transfert propre). Un détenteur injoignable ne se remplace jamais tout
    de suite : après le délai de grâce seul l'émulateur PDC est saisi (le seul rôle dont la saisie est sans danger pour l'annuaire) ; les autres
    rôles restent à un humain. Le nœud doit être maître depuis `settle` secondes (une bascule brève du cluster ne déplace rien).
    L'état (depuis quand maître, depuis quand chaque détenteur est muet) est gardé dans `statefile`."""
    now = int(now if now is not None else __import__("time").time())
    statefile = confined(statefile)
    try:
        st = json.loads(read_small(statefile).decode("utf-8")) if os.path.isfile(statefile) and not os.path.islink(statefile) else {}
    except (ValueError, UnicodeDecodeError, SystemExit):
        st = {}
    if not isinstance(st, dict):
        st = {}
    if not leader:
        _save_json(statefile, {})
        return {"state": "replica"}
    info = directory(conf)
    me = info["me"].upper()
    since = st.get("leaderSince") if isinstance(st.get("leaderSince"), int) and st["leaderSince"] <= now else now
    foreign = {r: str(o).upper() for r, o in info["fsmo"].items() if r in ROLE_NAMES and o and str(o).upper() != me}
    mine = sum(1 for r in ROLE_NAMES if str(info["fsmo"].get(r) or "").upper() == me)
    if not foreign:
        _save_json(statefile, {"leaderSince": since})
        return {"state": "held", "mine": mine}
    if now - since < settle:
        _save_json(statefile, {"leaderSince": since})
        return {"state": "settling", "wait": settle - (now - since), "roles": sorted(foreign)}
    addrs = {p["name"].upper(): p["addresses"] for p in peers(conf)}
    prev = st.get("down") if isinstance(st.get("down"), dict) else {}
    down = {}
    for h in sorted(set(foreign.values())):
        if not any(_tcp_up(a) for a in addrs.get(h, [])):
            down[h] = prev[h] if isinstance(prev.get(h), int) and prev[h] <= now else now
    _save_json(statefile, {"leaderSince": since, "down": down})
    transfer = sorted(r for r, h in foreign.items() if h not in down)
    seize = sorted(r for r, h in foreign.items() if h in down and r == "pdc" and now - down[h] >= grace)
    waiting = sorted(r for r, h in foreign.items() if h in down and r not in seize)
    return {"state": "plan", "transfer": transfer, "seize": seize, "waiting": waiting, "holders": sorted(set(foreign.values())),
            "down": {h: now - t for h, t in down.items()}}


def _take_dns_role(conf, role):
    import ldb
    from samba.auth import admin_session
    from samba.samdb import SamDB
    lp, sysdb = _samdb(conf)
    db = SamDB(url=os.path.join(lp.get("private dir"), "sam.ldb"), session_info=admin_session(lp, sysdb.get_domain_sid()), lp=lp)
    part = "DC=DomainDnsZones," if role == "domaindns" else "DC=ForestDnsZones,"
    obj = "CN=Infrastructure," + part + str(db.domain_dn() if role == "domaindns" else db.get_root_basedn())
    new_owner = str(db.get_dsServiceName())
    res = db.search(obj, attrs=["fSMORoleOwner"], scope=ldb.SCOPE_BASE)
    old = str(ldb.Dn(db, res[0]["fSMORoleOwner"][0].decode("utf8"))) if len(res) and "fSMORoleOwner" in res[0] else None
    if old and old.lower() == new_owner.lower():
        return
    m = ldb.Message()
    m.dn = ldb.Dn(db, obj)
    if old:
        m["fSMORoleOwner_Del"] = ldb.MessageElement(old, ldb.FLAG_MOD_DELETE, "fSMORoleOwner")
    m["fSMORoleOwner_Add"] = ldb.MessageElement(new_owner, ldb.FLAG_MOD_ADD, "fSMORoleOwner")
    db.modify(m)


def roles_apply(conf, action, roles):
    """Transfert (détenteur vivant) ou saisie, par la base LOCALE ouverte par root : aucun compte, aucun mot de passe. Rôle par rôle ;
    sortie JSON {role: ok}. Seul l'émulateur PDC peut être saisi."""
    if action not in ("transfer", "seize") or not roles or any(r not in ROLE_NAMES for r in roles):
        die("rôles ou action invalides")
    if action == "seize" and roles != ["pdc"]:
        die("seul l'émulateur PDC se saisit automatiquement")
    lp, db = _samdb(conf)
    url = os.path.join(lp.get("private dir"), "sam.ldb")
    out = {}
    for r in roles:
        if r in ("domaindns", "forestdns"):
            # la session « système » de root n'a pas le droit d'écrire dans ces partitions (vu au labo) : session d'administrateur du domaine,
            # ouverte localement par root, sans compte ni mot de passe ; même modification que samba-tool (retrait puis ajout du propriétaire)
            try:
                _take_dns_role(conf, r)
                out[r] = True
            except Exception as ex:
                out[r] = False
                sys.stderr.write("rôle %s refusé : %s\n" % (r, str(ex)[:300]))
            continue
        args = ["fsmo", "transfer" if action == "transfer" else "seize", "--role=" + r, "-s", conf, "-H", url] + (["--force"] if action == "seize" else [])
        rc, o, e = samba_tool(args)
        out[r] = rc == 0
        if rc:
            sys.stderr.write("rôle %s refusé : %s\n" % (r, " ".join((e or o).strip().splitlines()[-2:])[:300]))
    print(json.dumps(out, sort_keys=True))
    return 0 if all(out.values()) else 1


def listen_excluded(options, address):
    """« listen-on { !ADRESSE; … }; » dans le named.conf.options DÉPLOYÉ (pas dans un rendu de la console)."""
    try:
        text = read_small(options, 1 << 20).decode("utf-8", "replace")
    except SystemExit:
        return False
    found = False
    text = re.sub(r"//[^\n]*|#[^\n]*|/\*.*?\*/", " ", text, flags=re.S)      # commentaires de named.conf
    for m in re.finditer(r"(?<![\w-])listen-on(?![\w-])(?:\s+port\s+\d+)?\s*\{([^{}]*)\}\s*;", text):
        found = True
        items = [x.strip() for x in m.group(1).split(";") if x.strip()]
        if "!%s" % address in items or "! %s" % address in items:
            continue
        # une instruction « listen-on » qui ne l'exclut pas et qui n'est pas limitée à d'autres adresses explicites l'écouterait
        if any(x in ("any", "0.0.0.0/0") or "/" in x or x == address for x in items):
            return False
    return found          # sans « listen-on », BIND écoute toutes les adresses IPv4


def main():
    if len(sys.argv) < 2:
        die("usage : samba-helper.py SOUS-COMMANDE …", 2)
    cmd, a = sys.argv[1], sys.argv[2:]
    if cmd == "check-provision" and len(a) == 1:
        print(json.dumps(check_provision(a[0]), sort_keys=True))
    elif cmd == "check-nets" and len(a) == 1:
        print(",".join(check_nets(a[0])))
    elif cmd == "check-password" and len(a) in (1, 2):
        check_password(a[0], json.loads(a[1]) if len(a) == 2 else None)
    elif cmd == "check-confirm" and len(a) == 2:
        d = load_json(a[0])
        if set(d) != {"realm"} or norm_realm(d.get("realm")) != a[1]:
            die("confirmation incorrecte : saisir le nom du domaine")
    elif cmd == "render-conf" and len(a) == 5:
        sys.stdout.write(render_conf(load_json(a[0]), a[1], a[2], a[3], a[4]))
    elif cmd == "provision" and len(a) == 6:
        meta = load_json(a[0])
        pw = check_password(a[1], meta)
        sys.exit(provision(meta, pw, a[2], a[3], a[4], norm_address(a[5]) if a[5] else None))
    elif cmd == "check-secret" and len(a) == 1:
        # mot de passe d'un compte EXISTANT (jonction, rôles) : pas de règle de complexité, seulement une forme sûre
        pw = read_small(a[0], 1024).decode("utf-8", "replace").rstrip("\n")
        if not (1 <= len(pw) <= 128) or any(ord(c) < 32 or ord(c) == 127 for c in pw):
            die("mot de passe : 1 à 128 caractères, sans caractère de contrôle")
    elif cmd == "check-join" and len(a) == 1:
        print(json.dumps(check_join(a[0]), sort_keys=True))
    elif cmd == "join" and len(a) == 6:
        meta = load_json(a[0])
        pw = read_small(a[1], 1024).decode("utf-8").rstrip("\n")
        sys.exit(join(meta, pw, a[2], a[3], a[4], norm_address(a[5]) if a[5] else None))
    elif cmd == "demote" and len(a) == 3:
        sys.exit(demote(a[0], read_small(a[1], 1024).decode("utf-8").rstrip("\n"), norm_address(a[2]) or die("serveur invalide")))
    elif cmd == "fsmo-transfer" and len(a) == 3:
        sys.exit(fsmo_transfer(a[0], read_small(a[1], 1024).decode("utf-8").rstrip("\n"), norm_address(a[2]) or die("adresse invalide")))
    elif cmd == "roles-plan" and len(a) == 5 and a[2] in ("leader", "other") and a[3].isdigit() and a[4].isdigit():
        print(json.dumps(roles_plan(a[0], a[1], a[2] == "leader", int(a[3]), int(a[4])), sort_keys=True))
    elif cmd == "roles-apply" and len(a) == 3:
        sys.exit(roles_apply(a[0], a[1], [x for x in a[2].split(",") if x]))
    elif cmd == "peers" and len(a) == 1:
        print(json.dumps({"peers": peers(a[0])}, sort_keys=True))
    elif cmd == "render-krb5" and len(a) == 2:
        meta = load_json(a[0])
        sys.stdout.write(render_krb5(meta, with_self(meta, _peers_arg(a[1]))))
    elif cmd == "hosts-sync" and len(a) in (3, 4):
        realm = norm_realm(a[2]) or die("domaine invalide")
        lst = _peers_arg(a[1])
        if len(a) == 4:
            lst = with_self(load_json(a[3]), lst)
        sys.exit(hosts_sync(a[0], lst, realm))
    elif cmd == "replication" and len(a) == 1:
        print(json.dumps(replication(a[0]), sort_keys=True))
    elif cmd == "replicate-all" and len(a) == 2:
        sys.exit(replicate_all(a[0], norm_realm(a[1]) or die("pair invalide")))
    elif cmd == "reps-to" and len(a) == 1:
        print(reps_to(a[0]))
    elif cmd == "kcc" and len(a) in (1, 2):
        sys.exit(kcc(a[0], (norm_realm(a[1]) or die("serveur invalide")) if len(a) == 2 else None))
    elif cmd == "remove-dead" and len(a) == 2:
        sys.exit(remove_dead(a[0], a[1]))
    elif cmd == "directory" and len(a) == 1:
        print(json.dumps(directory(a[0]), sort_keys=True))
    elif cmd == "listen-excluded" and len(a) == 2:
        sys.exit(0 if listen_excluded(a[0], a[1]) else 1)
    else:
        die("sous-commande inconnue ou arguments incorrects : %s" % cmd, 2)


if __name__ == "__main__":
    main()
