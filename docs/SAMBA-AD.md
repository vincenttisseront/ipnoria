# Contrôleur de domaine Samba AD hébergé (itération B2.0)

Ipnoria peut héberger un **contrôleur de domaine Samba AD** pour remplacer un contrôleur Windows (comptes, groupes, postes joints, stratégies de groupe). Cette première itération crée **un domaine neuf** avec **un seul contrôleur** sur le nœud où l'on travaille. Le second contrôleur, la jonction à un domaine existant, la copie de SYSVOL et l'intégration DNS / DHCP viennent ensuite (voir `ROADMAP.md`).

## Parcours dans la console (Exploitation › Contrôleur de domaine, administrateur)

1. **Réserver** le domaine DNS, le nom NetBIOS, le nom du contrôleur, son **adresse dédiée** et les réseaux clients. Rien n'est créé. L'adresse doit être libre et dans un réseau de l'interface principale, différente de l'adresse de l'appliance et de l'adresse virtuelle du cluster.
2. **Déployer la configuration DNS** : le rendu de `named.conf.options` place `!<adresse>;` en tête de `listen-on`. Un seul service peut tenir le port 53 d'une adresse ; sans cette exclusion, le BIND d'Ipnoria prendrait l'adresse du contrôleur dès qu'elle apparaît (il suit les adresses ajoutées à chaud).
3. **Créer le domaine** : niveau fonctionnel 2016, schéma 88. Le compte `Administrator` reçoit le mot de passe saisi ou un mot de passe généré, **montré une seule fois**. Ipnoria ne le conserve pas.

## Frontière de privilèges

- La console dépose `samba-in/` (`provision.json`, `admin.pw` en 0600, `nets.json`, `confirm.json`) puis `.samba-request`. `ddibuntu-samba` (root, unité `ddibuntu-samba-request.path`) revalide tout avec `samba-helper.py`, efface le dépôt (`shred`) même en cas de refus et publie `/run/ddibuntu/samba-status.json` et `samba-result.json`, sans secret.
- `samba-tool domain provision` est appelé **dans le processus Python** de `samba-helper.py` : le mot de passe n'apparaît dans aucune ligne de commande.
- `smb.conf` est écrit par root à partir des seules valeurs validées (jamais repris de la console), avec `interfaces = <adresse>` et `bind interfaces only = yes` (jamais `interfaces = lo`, qui couvre toutes les adresses de `lo`), des dossiers de pid et de sockets propres (`/run/ddibuntu-samba`) et `dns forwarder` = adresse principale (BIND d'Ipnoria).
- Le domaine vit dans `/var/lib/ddibuntu/samba` (root, 0700). L'unité `ddibuntu-samba.service` pose l'adresse (`ExecStartPre`), lance `samba --foreground` et retire l'adresse à l'arrêt (`ExecStopPost`).
- Le paquet `samba-ad-dc` d'Ubuntu (`samba-ad-dc.service`) est désactivé et masqué : seul `ddibuntu-samba` démarre un contrôleur.

## Contrôles de root avant tout démarrage

- Le `named.conf.options` **déployé** exclut l'adresse (sinon : « déployez la configuration DNS »).
- Les ports 53, 88, 389, 445 et 636 de l'adresse sont libres.
- L'adresse n'est ni celle de l'appliance, ni l'adresse virtuelle du cluster, ni déjà posée ; doublon sur le réseau vérifié par `arping -D` quand il est présent.
- Le nœud n'est pas l'arbitre du cluster, et son rôle est connu.

## Pare-feu

`ddibuntu-fw` reçoit `SAMBA_ADDR` (l'adresse du contrôleur) et `SAMBA_NETS` (réseaux clients, IPv4). Les règles n'ouvrent les ports du contrôleur (TCP 53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269, 49152-65535 ; UDP 53, 88, 137, 138, 389, 464) **qu'à ces sources et que vers cette adresse**. L'arrêt referme les règles.

## Paquet et sécurité

Paquet **Samba d'Ubuntu 24.04** (4.19.5), corrigé par rétroportage : la version amont ne dit rien de l'état de correction, seule la **révision** compte. L'état publie la révision installée et `cveFixed` (révision ≥ `2:4.19.5+dfsg-4ubuntu9.7`, avis USN-8621-1 qui corrige CVE-2026-58221) ; la console affiche une alerte sinon. Cette révision minimale est à relever à chaque avis Ubuntu concernant le contrôleur.

## Limites de B2.0

- Un seul contrôleur ; aucune jonction du second nœud, aucune jonction à un domaine existant.
- Pas de copie de SYSVOL (B3), pas de renvoi DNS ni d'options DHCP automatiques (B4) : la zone du domaine est servie par le contrôleur, à régler à la main dans le BIND d'Ipnoria si les postes l'interrogent.
- LDAPS avec le certificat auto-signé de Samba ; certificat de la PKI d'Ipnoria non encore branché (essai de labo : le renouvellement demande un redémarrage de Samba).
- Domaine absent des sauvegardes de l'appliance.
- **Aucun poste Windows n'a été essayé** contre ce module.

## Tests

`tests/b47-samba-live.sh` (vrai Samba), `webui/tests/unit-samba.test.ts`, `webui/tests/e2e-iter65.test.ts` : voir `TESTING.md`.
