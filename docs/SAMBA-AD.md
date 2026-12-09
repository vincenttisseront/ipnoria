# Contrôleurs de domaine Samba AD hébergés (itérations B1, B2.0 à B2.3, B3a, B3b, B4, B5.0, B5.1 et B5.2a)

Ipnoria peut héberger un **contrôleur de domaine Samba AD** pour remplacer un contrôleur Windows (comptes, groupes, postes joints, stratégies de groupe). B2.0 crée **un domaine neuf** avec un premier contrôleur sur le nœud où l'on travaille ; B2.1 ajoute **un contrôleur par autre nœud de données** du cluster, qui rejoint ce domaine. La jonction à un domaine existant hors d'Ipnoria, la copie de SYSVOL et l'intégration DNS / DHCP viennent ensuite (voir `ROADMAP.md`).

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

## Second contrôleur (B2.1)

1. **Depuis la console du leader** (la base n'est inscriptible que là) : *Contrôleurs supplémentaires* → nœud de données, nom du contrôleur, adresse dédiée. L'adresse est ajoutée à l'exclusion de `listen-on` sur tous les nœuds.
2. **Déployer la configuration DNS** depuis le leader.
3. **Depuis la console du nœud réservé** (secondaire du cluster) : *Rejoindre le domaine*, avec le mot de passe du compte `Administrator` du domaine (utilisé une fois par root, effacé, jamais conservé). Les routes du contrôleur qui ne font que déposer une demande pour root (`join`, `fsmo`, `start`, `stop`, `refresh`, `uninstall`) sont autorisées sur un secondaire ; tout ce qui écrit en base reste réservé au leader.

**Pourquoi un `krb5.conf` et un bloc `/etc/hosts` propres au contrôleur.** Le résolveur de l'appliance (serveurs DNS de l'installation) ne connaît pas le domaine. Au labo : jonction possible par adresse (`--server`), mais réplication impossible (`WERR_NO_LOGON_SERVERS` faute de KDC trouvé, puis `WERR_FILE_NOT_FOUND` faute de résoudre `GUID._msdcs`). D'où :
- `/var/lib/ddibuntu/samba/etc/krb5.conf` (`Environment=KRB5_CONFIG` de l'unité) : KDC **nommés** (le contrôleur local d'abord), `dns_lookup_kdc = false` ; `/etc/krb5.conf` (intégration à un AD externe) n'est jamais touché ;
- un **bloc géré de `/etc/hosts`** (`# BEGIN ipnoria-samba` … `# END ipnoria-samba`) : nom, nom court et `GUID._msdcs` de chaque contrôleur ; le reste du fichier est conservé octet pour octet ;
- `/var/lib/ddibuntu/samba/etc/resolv.conf` (`Environment=RESOLV_CONF`) et `dns update command = samba_dnsupdate --use-samba-tool --rpc-server-ip=<adresse>` : les enregistrements DNS du contrôleur sont publiés par RPC auprès de lui-même (sinon `samba_dnsupdate` cherche le serveur primaire par le résolveur de l'appliance et échoue sans bruit).

Après la jonction, root lance `samba_dnsupdate`, le KCC local, puis **réplique chaque partition dans les deux sens** avec le compte machine : c'est ce qui crée les références `repsTo`, sans lesquelles aucune notification de changement ne part (une modification attend alors le tirage périodique). Mesuré au labo : 2 à 5 s dans chaque sens ensuite.

**Entretien** (`ddibuntu-samba-maint.timer`, toutes les 2 minutes) : recalcule `krb5.conf` et le bloc de `/etc/hosts` depuis l'annuaire local (redémarre le contrôleur si ses KDC changent, par exemple quand un autre nœud vient de rejoindre), et rejoue la réplication initiale s'il manque des `repsTo`. L'état publie les contrôleurs du domaine et la réplication entrante par partition (lue avec le compte machine, aucun mot de passe).

**Rôles et retrait** : *Prendre les rôles FSMO* transfère les sept rôles vers le contrôleur local (mot de passe `Administrator`, l'autre contrôleur doit répondre). Supprimer un contrôleur parmi plusieurs le **rétrograde** d'abord (mot de passe exigé ; refusé s'il détient encore des rôles), puis efface ses fichiers après 14 jours.

## Rejoindre le domaine existant (B2.2) — chemin de migration retenu

Décision du 2026-12-08 : la migration se fait **dans le domaine actuel**, pas vers un domaine neuf. Les contrôleurs d'Ipnoria rejoignent l'AD existant comme contrôleurs supplémentaires ; comptes, mots de passe, stratégies, postes joints et profils ne bougent pas. Ensuite : vérifier la réplication, transférer les rôles FSMO vers Ipnoria, puis retirer les contrôleurs Windows.

1. **Réserver** avec « Rejoindre le domaine existant » : domaine et nom NetBIOS **du domaine actuel**, nom et adresse du contrôleur d'Ipnoria, adresse d'un contrôleur existant (de préférence l'émulateur PDC) et **compte d'administration** (membre de « Domain Admins » ; `Administrator` par défaut, il peut avoir été renommé). Le niveau est imposé à 2016. Une zone de renvoi du domaine déjà gérée dans Ipnoria est tolérée (elle garde la main et n'est pas modifiée ; y ajouter les contrôleurs d'Ipnoria après la jonction) ; une zone primaire ou secondaire homonyme reste refusée. Sans zone gérée, le renvoi d'Ipnoria vise le contrôleur existant puis ceux d'Ipnoria.
2. **Déployer la configuration DNS.**
3. **Rejoindre le domaine** (pas de création : `samba_join_mode`) : mot de passe du compte choisi, utilisé une fois par root (`samba-tool domain join … DC --server=<contrôleur existant> --username=<compte>` avec `ad dc functional level = 2016`), effacé, jamais conservé. Le compte (sans secret) est noté dans `ipnoria-samba.json` et resservira pour les rôles et la rétrogradation.
4. Les contrôleurs supplémentaires (B2.1) rejoignent ensuite par le premier contrôleur d'Ipnoria.

**Ce qu'il faut savoir avant l'essai contre Windows (rien de cela n'est vérifié contre un contrôleur Windows ici) :**
- **Niveau 2016** : Samba 4.19 annonce le niveau 2016 avec l'option ci-dessus, mais ne le met en œuvre qu'en partie (documenté comme expérimental par les développeurs de Samba). Essayer sur un premier contrôleur, vérifier la réplication et garder les contrôleurs Windows tant que tout n'est pas vérifié.
- **SYSVOL** : Windows le réplique par DFS-R, que Samba ne parle pas : carte SYSVOL (B3a, ci-dessous), copie à sens unique depuis un contrôleur Windows puis `samba-tool ntacl sysvolreset`.
- **Heure** : les postes demandent l'heure au contrôleur et exigent une réponse signée (voir « Heure signée » ci-dessous).
- **Dernier contrôleur Windows** : il ne se retire pas proprement (il cherche un autre hôte de ses partitions DNS, et Samba ne s'annonce pas comme tel) : rétrogradation forcée côté Windows (ou arrêt définitif), puis **Retirer (disparu)** dans la carte de réplication (voir ci-dessous).
- **AD CS** : retirer l'autorité de son serveur avant de rétrograder ce contrôleur.
- Le nom du contrôleur ne doit pas se résoudre en `127.0.0.1` (Ipnoria pose le bloc géré de `/etc/hosts`).

Le parcours « domaine neuf » (B5.0 à B5.2) reste dans le code comme solution de repli ; il n'est plus le chemin retenu.

## SYSVOL copié depuis un contrôleur Windows (B3a)

Windows réplique SYSVOL (stratégies de groupe, scripts) par DFS-R, que Samba ne met pas en œuvre : un contrôleur d'Ipnoria qui rejoint le domaine reçoit l'annuaire, mais pas ces fichiers. Carte **SYSVOL** (contrôleur en service, au moins un autre contrôleur dans le domaine) :

- **Copier SYSVOL** depuis un contrôleur du domaine (par défaut le contrôleur existant de la réservation), avec le compte de la jonction ; le mot de passe sert à une connexion SMB **signée**, puis est oublié. Root (`samba-sysvol.py`) vérifie que l'adresse est celle d'un contrôleur de ce domaine dans l'annuaire local, et refuse si un contrôleur d'Ipnoria détient l'émulateur PDC (les stratégies s'éditent alors chez Ipnoria, une copie depuis Windows les écraserait).
- Seuls `Policies`, `scripts` et `StarterGPOs` sont copiés ; noms revalidés (aucun séparateur, `..`, flux, caractère de contrôle, doublon à la casse près), 24 niveaux, 50 000 fichiers, 2 Gio et 256 Mio par fichier au plus. La copie est faite hors du partage (`state/sysvol-pull/`), puis échangée d'un coup avec la version en place, qui devient la **copie précédente** (bouton de retour arrière ; un second retour arrière annule le premier).
- Un fichier **changé sur ce contrôleur** depuis la dernière copie (ou présent avant la première) fait refuser la copie, avec la liste ; on peut alors **forcer** pour l'écraser.
- Après l'échange : `samba-tool ntacl sysvolreset` (les droits NT sont recalculés depuis l'annuaire, pas copiés), `sysvolcheck`, et comparaison des stratégies de l'annuaire avec leurs dossiers (stratégie sans dossier = non appliquée par les postes). Une stratégie pas encore répliquée dans l'annuaire local apparaît comme « dossier sans stratégie » : attendre la réplication puis **Contrôler**.
- La copie manuelle sert à un premier essai ou à un contrôleur source qui refuserait le compte machine ; en temps normal, la **synchronisation automatique** (B3b, ci-dessous) s'en charge.

**Deux défauts trouvés en l'essayant (corrigés)** : (1) `winbindd socket directory` ne déplace que le socket du serveur ; les clients (smbd compris) le cherchent toujours à `/run/samba/winbindd`, si bien que **toute session SMB échouait** (`NT_STATUS_INTERNAL_ERROR` : GPO et scripts illisibles par les postes). L'option n'est plus écrite ; l'unité crée `/run/samba`. (2) SYSVOL est sous le dossier du contrôleur, fermé (0700) : smbd ouvre les fichiers sous l'identité de l'utilisateur, et **seul Administrator** (associé à root) passait. Le dossier du contrôleur et `state/` sont maintenant en **traversée seule (0711)** à chaque démarrage et à chaque entretien ; `private/`, `etc/` et les bases restent fermés.

**Un seul winbindd par machine** : le winbindd de RADIUS (PEAP-MSCHAPv2, membre du domaine) utiliserait aussi `/run/samba`, et smbd lui demanderait les identités (droits de fichiers faux). Root refuse donc de créer, joindre ou démarrer un contrôleur sur un nœud **joint au domaine pour RADIUS** (`Conflicts=` dans l'unité en filet). Sur un nœud qui héberge un contrôleur, RADIUS passe par le winbindd du contrôleur (section suivante).

## Retrait d'un contrôleur disparu (dernier contrôleur Windows)

Carte de réplication → « Retirer *NOM* (disparu) », pour un contrôleur du domaine qui n'est pas à Ipnoria, **une fois rétrogradé de force ou éteint pour de bon**. Confirmation par la saisie de son nom.

- Refus (console et root) : contrôleur d'Ipnoria (utiliser sa désinstallation), nom absent de l'annuaire local, contrôleur qui **détient encore un rôle FSMO** (les transférer vers Ipnoria tant qu'il répond).
- Root : `samba-tool domain demote --remove-other-dead-server=<nom>` sur la **base locale** (aucun compte, aucun mot de passe), puis `samba-tool dbcheck --cross-ncs --fix --yes` et un second `dbcheck` sans réparation pour le compte des erreurs restantes. Les suppressions se répliquent vers les autres contrôleurs ; `krb5.conf` et `/etc/hosts` sont recalculés.
- Les enregistrements DNS du contrôleur retiré sont marqués supprimés (`dNSTombstoned`), comme le fait AD ; le nettoyage les purge plus tard.
- Un contrôleur ainsi retiré ne doit **jamais** être rallumé tel quel.

## Heure signée (MS-SNTP)

Les postes Windows d'un domaine prennent l'heure sur un contrôleur et **refusent une réponse non signée** (signature = MD5 de la clé du compte machine du poste et du paquet NTP). Kerberos exige des horloges proches : sans cela, les ouvertures de session finissent par échouer.

- `chrony` est installé sur l'appliance (il **remplace `systemd-timesyncd`**, les deux paquets sont en conflit) et reste le client de temps de la machine, avec les mêmes sources par défaut.
- Sur un nœud qui héberge un contrôleur, root écrit `/etc/chrony/conf.d/ipnoria-samba.conf` : `ntpsigndsocket /var/lib/ddibuntu/samba/ntp_signd` et un `allow` par réseau client du contrôleur ; le dossier du socket est `root:_chrony` 0750. Le bloc suit les réseaux (entretien toutes les 2 minutes et après chaque demande) et disparaît à la désinstallation ; chrony n'est redémarré que s'il change.
- `smb.conf` déclare `ntp signd socket directory` ; Samba signe chaque réponse que chrony lui transmet. Le pare-feu ouvre UDP 123 sur l'adresse du contrôleur aux seuls réseaux clients.
- L'état publie : chrony présent, bloc en place, socket de signature, port 123 écouté ; la carte du contrôleur l'affiche (« Heure des postes »).
- **Vérifié au banc** (`b48`) : un **chronyd réel** chargé avec le bloc généré répond à une requête MS-SNTP en UDP (NTP v3 + RID + 16 octets, comme w32time) par une réponse signée par Samba, qui se vérifie avec le mot de passe réel d'un compte de poste et pas avec un autre ; par le socket `ntp_signd` directement, un compte inexistant est refusé. À savoir : chrony ignore une requête NTP **v4** suivie de ces 20 octets. **Non vérifié** : un poste Windows.
- Le contrôleur qui détient l'émulateur PDC doit avoir une bonne source de temps (celle de chrony, ou à régler) : c'est la référence du domaine une fois les rôles transférés.

## SYSVOL synchronisé automatiquement depuis l'émulateur PDC (B3b)

À chaque entretien (toutes les 2 minutes), chaque contrôleur d'Ipnoria reproduit SYSVOL depuis **le contrôleur qui détient l'émulateur PDC**, là où les stratégies s'éditent : un contrôleur Windows pendant la migration, un contrôleur d'Ipnoria après le transfert des rôles. Le sens suit les rôles tout seul.

- Connexion SMB signée avec **le compte machine du contrôleur** (Kerberos) : ni mot de passe, ni clé SSH, ni port supplémentaire. (Le canal SSH + `rrsync` envisagé par la spec n'est plus nécessaire.)
- La liste distante (noms, tailles, dates) est comparée à celle de la dernière copie : **rien n'est téléchargé** tant qu'elle ne change pas.
- Mêmes règles que la copie manuelle (B3a) : dossiers copiés, noms et plafonds, copie à côté puis échange, copie précédente, `sysvolreset`, contrôle.
- Le contrôleur qui détient l'émulateur PDC est la **source** : il ne copie rien et note l'empreinte de son SYSVOL à chaque passage. Après un transfert des rôles, seuls les fichiers changés depuis ce dernier passage peuvent être en conflit.
- **Conflit** : un fichier changé sur ce contrôleur depuis la dernière copie, **et** différent de la version qui arrive, suspend la synchronisation (rien n'est écrasé, liste publiée). Un fichier changé ici mais identique à la source n'est pas un conflit (règle appliquée aussi à la copie manuelle). Carte SYSVOL : **Forcer** écrase (copie précédente gardée).
- Carte SYSVOL : état (source, à jour, synchronisé, suspendu, arrêtée, en échec), **Synchroniser maintenant**, **Arrêter** / **Remettre en marche** (marque root `state/sysvol-pull/auto-disabled`). Résultat publié dans `/run/ddibuntu/samba-sysvol-auto.json` (à part de la copie manuelle) ; le journal ne note que les copies, conflits et erreurs.
- **Vérifié au banc** (`b48`) : nœud 2 miroir du nœud 1 sans aucun secret ; second passage sans téléchargement ; ajout à la source copié ; fichier changé ici → suspendu, rien écrasé, puis forcé ; arrêt et remise en marche ; après le transfert des rôles, le sens s'inverse et un script créé sur le nouvel émulateur PDC arrive sur l'autre contrôleur. **Non vérifié** : un contrôleur Windows comme source (le compte machine y a le droit de lecture de SYSVOL comme tout compte authentifié).

## Rôles qui suivent le maître du cluster (B3c) — la parade à DFS-R

Samba n'a pas DFS-R : SYSVOL (stratégies de groupe, scripts) ne se copie qu'**à sens unique, depuis le contrôleur qui détient l'émulateur PDC** (B3b). La parade est donc de faire en sorte que cet émulateur PDC, et les autres rôles de l'annuaire, soient toujours sur le contrôleur du **nœud maître du cluster** : la source de SYSVOL se déplace avec le maître, et les autres contrôleurs la suivent.

Carte « Rôles qui suivent le maître du cluster » (page du contrôleur), arrêtée par défaut. En marche, à chaque entretien d'un nœud **maître** (ou seul) :
- il attend d'être maître depuis quelques minutes (une bascule brève du cluster ne déplace rien) ;
- si un autre contrôleur détient des rôles et répond : **dernière copie de SYSVOL depuis lui** (ce qui y a été édité n'est pas perdu), puis transfert des rôles un par un. Si cette copie échoue ou si des fichiers ont changé ici (conflit), rien n'est déplacé et une alerte l'explique ;
- si le détenteur ne répond plus depuis 15 min : seul l'**émulateur PDC** est saisi (saisie sans danger pour l'annuaire). Les six autres rôles (maître RID, schéma, noms de domaine, infrastructure, partitions DNS) attendent une décision humaine : « Retirer un contrôleur disparu » puis « Reprendre maintenant ». Une saisie hâtive du maître RID ou du schéma peut corrompre l'annuaire ;
- un nœud qui n'est pas maître ne fait rien (il reçoit SYSVOL).

Aucun mot de passe : le transfert et la saisie passent par la base locale ouverte par root (les rôles des partitions DNS par une session d'administrateur locale). **Où éditer les stratégies :** toujours sur le contrôleur qui détient l'émulateur PDC (affiché sur la carte) ; les consoles de gestion des stratégies s'y connectent par défaut. Une modification faite ailleurs est signalée (conflit de SYSVOL) et jamais écrasée sans accord.

Pendant la migration, le suivi peut aussi **reprendre les rôles d'un contrôleur Windows** vivant, ce qui est l'étape « rôles » du parcours : à mettre en marche seulement quand les contrôleurs d'Ipnoria sont prêts (réplication saine, SYSVOL copié).

Alerte « rôles qui ne suivent pas le maître » (blocage, détenteur muet, erreur) ; état relayé par la santé du nœud. Délais réglables côté appliance (`DDI_SAMBA_ROLES_SETTLE`, `DDI_SAMBA_ROLES_GRACE`, 180 s et 900 s par défaut). Testé sur deux vrais contrôleurs (`tests/b50-samba-roles-live.sh`).

## Alertes des contrôleurs de domaine

Chaque nœud ajoute à sa santé (`ddibuntu-health`, chaque minute, relayée par etcd) un **résumé sans secret** de son contrôleur, relu depuis les états publiés par `ddibuntu-samba` : nom, état, nombre de contrôleurs, partitions en échec, heure signée, synchronisation de SYSVOL, niveau de correctif. Le service `ddibuntu-samba` entre aussi dans la liste des services (attendu s'il est activé). Le moteur d'alertes du leader en tire, **pour chaque contrôleur du cluster** (notifications, silences et rappels habituels) :

| Règle | Gravité | Quand |
|---|---|---|
| `node.service_down` (« samba ») | avertissement | le contrôleur activé n'est pas actif |
| `samba.replication_failing` | avertissement | au moins deux contrôleurs et une partition à **3 échecs consécutifs** ou plus (un échec isolé, connexion coupée pendant un redémarrage du pair, se résorbe seul : vu au banc) |
| `samba.time_unsigned` | avertissement | chrony absent, bloc absent, socket de signature absent, ou port 123 non écouté (la cause est dans le message) |
| `samba.sysvol_conflict` | avertissement | synchronisation de SYSVOL suspendue (fichiers changés sur ce contrôleur) |
| `samba.sysvol_failing` | avertissement | synchronisation de SYSVOL en échec depuis moins d'une heure |
| `samba.status_stale` | avertissement | état du contrôleur non republié depuis 15 minutes (entretien arrêté : réplication, SYSVOL et heure ne sont plus suivis) |
| `samba.cve` | **critique** | révision du paquet Samba sous le minimum corrigé connu (même contrôleur arrêté) |

## RADIUS (PEAP-MSCHAPv2) par le contrôleur hébergé

Sur un nœud qui héberge un contrôleur, PEAP-MSCHAPv2 est vérifié par **le winbindd du contrôleur lui-même** : aucun compte machine de RADIUS, aucun second winbindd, aucun secret.

- Onglet RADIUS → Mot de passe : « Ce nœud héberge un contrôleur du domaine… » → **Utiliser ce contrôleur**, puis **redéployer** RADIUS depuis le leader. Root (`ddibuntu-radius usedc`) écrit `hosted.json` et une configuration cliente minimale `ntlm-hosted.conf` (0644 : nom du domaine et dossier d'état du contrôleur, pour trouver son canal privilégié), et ouvre `state/winbindd_privileged` du contrôleur au groupe `freerad` (0750 ; l'entretien du contrôleur le maintient). Le module `mschap` appelle `ntlm_auth --configfile=…/ntlm-hosted.conf`.
- Refus : nœud **joint** pour RADIUS (retirer d'abord la jonction), nœud sans contrôleur. « Ne plus utiliser ce contrôleur » (`nodc`) revient au mode sans contrôleur.
- Le contrôleur déclare `ntlm auth = mschapv2-and-ntlmv2-only` : MSCHAPv2 accepté (RADIUS de ce nœud, et RADIUS ou NPS d'ailleurs par NETLOGON), **NTLMv1 toujours refusé**. Sans cela (valeur par défaut `ntlmv2-only`), le bon mot de passe est refusé (vu au labo).
- **Vérifié au banc** : `b40`, **FreeRADIUS réel et vraies poignées de main PEAP (`eapol_test`)** contre un contrôleur Samba réel : bon mot de passe accepté avec le VLAN de la règle, UPN accepté, mauvais mot de passe, compte désactivé et compte sans règle refusés, aucun winbindd de RADIUS lancé ; `b47`, contrôleur provisionné par Ipnoria : la ligne `ntlm_auth` exacte du module, sous identité non privilégiée (réponse MSCHAPv2 calculée, RFC 2759), clé NT pour le bon mot de passe, refus sinon ; sans le groupe sur le canal, refus. **Non vérifié** : un poste Windows.
- `ntlm_auth` utilise **aussi** le canal public de winbindd (`/run/samba/winbindd`) : rien ne doit le masquer à FreeRADIUS (l'unité du paquet ne le fait pas ; seul `PrivateTmp`).

**Migrer un nœud qui sert PEAP** (le compte machine de RADIUS doit partir avant le contrôleur) :
1. de préférence sur le **secondaire** du cluster d'abord (RADIUS n'y tourne pas) : RADIUS → **Retirer la jonction** de ce nœud ;
2. contrôleur : réserver, déployer le DNS, **rejoindre le domaine** ;
3. RADIUS → **Utiliser ce contrôleur**, puis redéployer ;
4. basculer le cluster sur ce nœud, et refaire 1 à 3 sur l'autre.
Sur un appareil seul, PEAP est interrompu entre les étapes 1 et 3 (le temps de la jonction du contrôleur, quelques minutes).

## Contrôles de root avant tout démarrage

- Le `named.conf.options` **déployé** exclut l'adresse (sinon : « déployez la configuration DNS »).
- Les ports 53, 88, 389, 445 et 636 de l'adresse sont libres.
- L'adresse n'est ni celle de l'appliance, ni l'adresse virtuelle du cluster, ni déjà posée ; doublon sur le réseau vérifié par `arping -D` quand il est présent.
- Le nœud n'est pas l'arbitre du cluster, et son rôle est connu.

## Pare-feu

`ddibuntu-fw` reçoit `SAMBA_ADDR` (l'adresse du contrôleur) et `SAMBA_NETS` (réseaux clients, IPv4). Les règles n'ouvrent les ports du contrôleur (TCP 53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269, 49152-65535 ; UDP 53, 88, 137, 138, 389, 464) **qu'à ces sources et que vers cette adresse**. L'arrêt referme les règles.

## Paquet et sécurité

Paquet **Samba d'Ubuntu 24.04** (4.19.5), corrigé par rétroportage : la version amont ne dit rien de l'état de correction, seule la **révision** compte. L'état publie la révision installée et `cveFixed` (révision ≥ `2:4.19.5+dfsg-4ubuntu9.7`, avis USN-8621-1 qui corrige CVE-2026-58221) ; la console affiche une alerte sinon. Cette révision minimale est à relever à chaque avis Ubuntu concernant le contrôleur.

## Vagues d'activation des comptes (B5.1)

Carte « Activation des comptes par vagues » de l'onglet Migration, sur le nœud du contrôleur. Les comptes repris restent désactivés jusqu'à leur vague.

- **Comptes repris** : root publie la liste des seuls comptes créés par la reprise (`/run/ddibuntu/samba-accounts.json` : nom, UPN, courriel, actif, mot de passe à changer, dernière connexion ; nom du domaine et NetBIOS), sans secret.
- **Vagues** : nom unique, membres pris parmi les comptes repris, un membre dans une seule vague ; état gardé sur le nœud (`samba-waves.json`, sans secret). Une vague active n'est ni modifiable ni supprimable.
- **Prérequis de l'activation** : chaque membre a une adresse de courriel valide (sinon la liste des membres en cause est renvoyée) ; le serveur d'envoi est celui des alertes (Système › Alertes) et doit **chiffrer** la connexion (STARTTLS ou TLS) **et vérifier le certificat** ; confirmation par la saisie du nom de la vague.
- **Activation** : la console génère un mot de passe temporaire par membre (4 groupes de 4 caractères lisibles, quatre catégories, jamais le nom du compte, ~91 bits) et le dépose pour root (`accounts.json`, 0600, effacé par root après la demande) ; root (`samba-import.py activate`) le pose, exige son changement à la prochaine ouverture de session et réactive le compte, **uniquement pour un compte créé par la reprise** ; la console envoie ENSUITE un courriel par membre (identifiant UPN et NETBIOS\compte, mot de passe temporaire), puis oublie le mot de passe. Les mots de passe ne passent que par la mémoire de la console : ni base, ni fichier de la console, ni audit, ni journal, ni état publié.
- **Suivi** : par membre, courriel envoyé ou en échec, compte actif, connexion faite (mot de passe changé), « non utilisé » 7 jours après l'envoi.
- **Renvoi** : pour un membre actif qui n'a pas encore ouvert de session (courriel en échec, perdu…), un NOUVEAU mot de passe est posé et envoyé ; l'ancien ne vaut plus.
- **Désactivation** (retour arrière) : confirmée par le nom ; root désactive les comptes de la vague ; rien n'est supprimé. Une reprise rejouée ne réactive ni ne désactive jamais un compte.
- Ces routes ne font que déposer des demandes pour root et tenir l'état du nœud : elles sont permises sur un secondaire (contrôleur supplémentaire).

Limites : un courriel porte le mot de passe en clair jusqu'à la boîte du destinataire (le chiffrement ne couvre que le trajet vers le serveur d'envoi) ; d'où un mot de passe **temporaire, à changer** et la désactivation possible des comptes non utilisés. **Aucun poste Windows essayé** (changement du mot de passe à la première ouverture de session sur un poste).

## Bascule des postes, côté Ipnoria (B5.2a)

Décisions de l'utilisateur (2026-12-08) : **reprendre l'ancien profil** de chaque utilisateur, les postes utilisent **déjà le DNS d'Ipnoria** (le renvoi B4 suffit), le script est lancé par une **GPO de démarrage dans l'AD actuel**, limitée au groupe de la vague (B5.2b).

- **Inventaire** : l'aperçu de la reprise lit aussi les postes Windows de la source (ni serveurs, ni contrôleurs, ni autres systèmes, nom NetBIOS valide), rattachés à leur OU reprise ; gardés sur le nœud (`samba-import-computers.json`), jamais dans le plan déposé pour root.
- **Vagues** : une vague peut contenir des utilisateurs et des postes (un poste dans une seule vague). « Ouvrir la bascule » (confirmée par le nom) exige le keytab du service (celui de l'enrôlement 0.18 : les postes s'authentifient avec leur compte de l'**ancien** domaine), l'annuaire actuel connecté (vérification du compte du poste, recherche des utilisateurs de ses profils) et des comptes repris. Une vague à bascule ouverte n'est ni modifiable ni supprimable.
- **Point de bascule** `POST /api/migrate/v1/machine`, public, ouvert par la seule authentification Kerberos « Negotiate » du compte machine ; invisible (404) quand aucune bascule n'est ouverte ; refus journalisés (borne par principal) : compte utilisateur, poste hors vague ouverte, compte désactivé dans l'ancien annuaire, plus de 6 demandes par heure. Corps : `{ "profiles": [SID…] }` (SID des profils présents sur le poste, 64 au plus).
- **Préparation juste à temps** : la console génère un mot de passe de jonction (32 caractères, ~190 bits), le dépose pour root (0600, effacé) ; root crée le compte `NOM$` du poste dans l'OU reprise correspondante (sinon `CN=Computers`), actif, avec `dNSHostName` et SPN `HOST`, ou lui pose un nouveau mot de passe s'il est préparé mais pas encore joint ; un compte d'ordinateur qu'Ipnoria n'a pas préparé n'est jamais touché ; **un poste déjà joint** (il a changé lui-même son mot de passe) n'est plus réinitialisé. La réponse (`Cache-Control: no-store`) donne le domaine, le NetBIOS, le DN du compte, le mot de passe de jonction, les adresses des contrôleurs et la **correspondance ancien SID → nouveau SID** des seuls utilisateurs repris. Le mot de passe n'existe que le temps de la réponse : ni base, ni fichier, ni audit, ni journal.
- Les préparations passent une à une (20 postes en attente au plus ; au-delà : 503 avec `Retry-After`, le poste réessaie).
- **Suivi** par poste : contacté, compte préparé, profils trouvés, joint (vu par le contrôleur), erreur.

Vérifié : vrai jeton Kerberos d'un poste de l'ancien domaine, préparation par le vrai root dans un vrai domaine cible, hachage NT du domaine = mot de passe renvoyé, correspondance des SID (e2e-iter69) ; sur un contrôleur en service, ticket Kerberos du poste avec le mot de passe de jonction puis changement de ce mot de passe par le poste, détecté comme « joint » (b48). **Non vérifié** : la jonction d'un vrai poste Windows (B5.2b).

## DNS du domaine (B4)

Les postes trouvent leurs contrôleurs par DNS (enregistrements SRV de la zone du domaine). Dès la réservation, le rendu du BIND d'Ipnoria contient une **zone de renvoi gérée** : `zone "<domaine>" { type forward; forward only; forwarders { <adresses de tous les contrôleurs réservés>; }; }`, dans chaque vue récursive, recalculée à chaque contrôleur ajouté ou retiré (à déployer, comme l'exclusion d'adresse). Un poste qui interroge Ipnoria trouve donc le domaine ; ses **mises à jour DNS vont directement au contrôleur** désigné par le SOA de la zone (une mise à jour envoyée au BIND est refusée : vu au labo). Dans l'autre sens, chaque contrôleur renvoie au BIND d'Ipnoria ce qu'il ne sert pas (`dns forwarder`, B2.0).

- **DNSSEC** : la zone d'un domaine AD n'est pas signée, et son nom n'existe pas (ou n'est pas délégué) dans le DNS public ; quand la validation est active, `validate-except { "<domaine>"; }` est ajouté pour ce **seul** domaine, sans quoi les réponses renvoyées risquent d'être rejetées (SERVFAIL). **Non vérifié au labo** : le banc n'a pas d'accès DNSSEC réel (le DNS sortant y est intercepté).
- **Zone homonyme** : une zone du même nom gérée dans Ipnoria masquerait le domaine. La réservation est refusée (`samba_realm_zone_exists`) ; si une telle zone est créée ensuite, la zone de renvoi n'est pas rendue (dans cette vue) et la page l'indique.
- La zone de renvoi passe telle quelle sur le nœud secondaire du cluster (dérivation de `ddibuntu-reload`, comme toute zone de renvoi).

**Options DHCP du domaine.** Réglages du DHCP › Paramètres : « Domaine hébergé par Ipnoria » donne aux étendues incluses dans les réseaux clients du domaine (premier contrôleur et membres) le **nom de domaine** et le **suffixe de recherche** du domaine ; « Heure des contrôleurs » y ajoute leurs adresses comme serveurs de temps (les postes du domaine suivent déjà la hiérarchie du domaine). Ces valeurs passent **sous** les options globales et celles de l'étendue, qui gardent la priorité. Les serveurs DNS ne sont pas imposés : les postes utilisent le DNS d'Ipnoria, qui renvoie la zone du domaine vers les contrôleurs.

Restent à faire : zones inverses, mises à jour DNS du DHCP vers la zone du domaine.

## Rapport de compatibilité de l'AD source (B1)

Onglet « Migration depuis un AD » de la même page. L'administrateur déclare l'annuaire source (un à cinq serveurs `ldaps://`, un compte de lecture ordinaire, l'autorité de certification facultative) ; le mot de passe est saisi à chaque rapport, utilisé pour une seule liaison puis oublié (ni base, ni audit, ni journal). Le certificat LDAPS est toujours vérifié. **Ipnoria n'écrit rien** dans la source : uniquement des recherches paginées (200 000 objets au plus par liste, signalé sinon), 3 minutes au plus. Seul l'annuaire lui-même note la connexion du compte de lecture (`lastLogonTimestamp`, à la première liaison réussie puis au plus une fois tous les 14 jours environ ; vu au labo).

Le rapport (clé `samba_migration_report`) garde des comptes et des noms de contrôleurs, d'autorités et de partenaires d'approbation, jamais d'attribut secret : LAPS, BitLocker et FGPP sont **comptés** (présence de l'attribut ou de l'objet), jamais lus.

Chemin proposé selon la source et le niveau fonctionnel du domaine :

| Source | Chemin | Autre chemin |
|---|---|---|
| Samba AD | jonction | domaine neuf |
| AD Microsoft, niveau ≤ 2012 R2 | jonction | domaine neuf |
| AD Microsoft, niveau 2016 (Windows Server 2016 à 2022) | domaine neuf et rejonction des postes | essai de jonction sur une copie isolée |
| AD Microsoft, niveau 2025 ou inconnu | domaine neuf | — |

Exchange dans le schéma est **bloquant**. Les vagues de bascule esquissées : un pilote de 10 % des postes Windows **actifs** (2 au moins), puis des vagues de 10 postes ; un serveur ou une machine Linux désactivé ne retire aucun poste (corrigé en B5.0, comme un attribut absent qui valait 0 au lieu de « inconnu » : un annuaire sans Exchange était signalé avec Exchange). Ni la jonction à un domaine existant ni l'assistant de bascule ne sont encore proposés : le rapport sert à décider.

## Reprise de l'annuaire (B5.0)

Même onglet, carte « Reprise de l'annuaire », **sur le nœud qui héberge un contrôleur** (la reprise écrit dans sa base locale, que Samba réplique ensuite vers l'autre contrôleur : 1 s au banc). Chemin « domaine neuf » : unités d'organisation, groupes et utilisateurs de l'AD source sont recréés dans le domaine d'Ipnoria ; les postes rejoindront ce domaine plus tard (B5.1).

1. **Aperçu** : la console lit la source (même source et même compte de lecture que B1, mot de passe saisi à chaque fois), construit un **plan** (objets identifiés par leur `objectGUID` dans la source, quelques attributs sans effet sur la sécurité), le garde sur ce nœud (`samba-import-plan.json`, 0640, sans secret) et le dépose. Root (`ddibuntu-samba import` → `samba-import.py preview`) revalide tout et calcule ce que ferait l'application **sans rien écrire** ; il publie compteurs et détail (`/run/ddibuntu/samba-import.json`) avec l'empreinte SHA-256 du plan.
2. **Application** : après confirmation dans une modale, la console redépose le **même texte** avec cette empreinte ; root refuse tout autre plan, un aperçu de plus de 24 heures, et un aperçu déjà appliqué (chaque application en exige un nouveau).

Règles (root) :
- une table de correspondance `identifiant source → objectGUID cible` (`<domaine>/migration/map.json`, root, 0600) désigne les objets **créés par la reprise** : eux seuls sont mis à jour, déplacés ou voient leurs membres changer ; un nom déjà pris dans le domaine cible est un **conflit**, signalé, objet jamais touché (Administrator, Domain Admins, Domain Controllers, DnsAdmins…) ; un objet sous une OU en conflit est écarté ;
- **comptes créés désactivés** (`userAccountControl` 514), mot de passe aléatoire de 40 caractères jamais écrit nulle part, à changer à la première ouverture de session ; la reprise ne réactive jamais un compte ;
- **rien n'est supprimé** : un objet disparu de la source est signalé (« absent de la source ») ; un objet repris puis supprimé dans la cible n'est pas recréé ;
- appartenance : seuls les membres créés par la reprise sont ajoutés ou retirés ; un membre ajouté à la main dans la cible est conservé ;
- jamais repris : objets système (`isCriticalSystemObject`, RID < 1000), comptes d'ordinateur et d'approbation, groupes intégrés ou de type inconnu, donc **aucune appartenance aux groupes privilégiés** ; comptes désactivés dans la source seulement sur demande ;
- attributs repris : nom, prénom, nom affiché, description, courriel, téléphones, titre, service, société, bureau, matricule, script d'ouverture de session, dossier et lecteur personnels ; UPN réécrit dans le domaine cible (préfixe conservé) ; responsable ;
- le domaine source est fixé à la première application : le plan d'un autre domaine est refusé ; source et cible de même nom refusées.

Côté source, une liste découpée en tranches (`member;range=…`, AD Microsoft au-delà de 1 500 membres) est lue en entier ; le groupe principal autre que « Domain Users » est repris comme appartenance. **Jamais essayé avec un AD Microsoft comme source.**

## Conflit de SYSVOL après saisie : choix par stratégie (B3d)

Quand l'émulateur PDC a changé de détenteur (arrêt, saisie) et que l'ancien détenteur revient avec des éditions non copiées, la synchronisation
de SYSVOL est suspendue et **rien n'est écrasé**. La carte SYSVOL nomme maintenant les **stratégies** en conflit (nom lu dans l'annuaire, nombre
de fichiers), les fichiers hors stratégie (scripts, modèles) étant comptés à part. « Choisir quelle version garder » :

- la version de la **source** (détenteur actuel de l'émulateur PDC) s'applique toujours ici : un contrôleur de domaine n'a pas le droit d'écrire
  dans SYSVOL de la source, la version d'ici ne peut donc pas devenir « la » version ;
- la version d'ici est **toujours mise en quarantaine** avant d'être remplacée (`state/sysvol-pull/sysvol-quarantine/<date>/`, 10 entrées
  gardées, fichiers de plus de 256 Mio ignorés) ; le « forcer » historique en fait autant ;
- pour chaque stratégie cochée « garder aussi la mienne », la version d'ici est sauvegardée (`samba-tool gpo backup`, compte machine, sans mot
  de passe) **avant toute modification**, puis restaurée comme **nouvelle stratégie** « <nom> (récupérée AAAA-MM-JJ) » sur l'émulateur PDC, d'où
  elle se réplique partout. Seule cette restauration demande le compte d'administration du domaine, saisi dans une fenêtre propre puis oublié ;
- si la restauration échoue (mauvais mot de passe, PDC injoignable), la source s'applique quand même et la stratégie reste restaurable depuis la
  liste « Versions mises de côté » (bouton « Restaurer comme nouvelle stratégie »), sans rien perdre ;
- l'alerte « SYSVOL : synchronisation suspendue » nomme les stratégies concernées.

Procédure complète avec retour arrière à chaque étape : [MIGRATION-RUNBOOK.md](MIGRATION-RUNBOOK.md).

## Limites de B2.0

- Un contrôleur par nœud de données ; aucune jonction à un domaine existant hors d'Ipnoria (Samba ou Windows).
- Perte d'un nœud : aucun transfert automatique des rôles, aucune saisie des rôles d'un contrôleur disparu depuis la console.
- Un contrôleur qui rejoint le domaine a un SYSVOL vide tant que la copie (B3) n'existe pas.
- Pas de copie de SYSVOL (B3), pas de renvoi DNS ni d'options DHCP automatiques (B4) : la zone du domaine est servie par le contrôleur, à régler à la main dans le BIND d'Ipnoria si les postes l'interrogent.
- LDAPS avec le certificat auto-signé de Samba ; certificat de la PKI d'Ipnoria non encore branché (essai de labo : le renouvellement demande un redémarrage de Samba).
- Domaine absent des sauvegardes de l'appliance.
- **Aucun poste Windows n'a été essayé** contre ce module.

## Tests

`tests/b47-samba-live.sh` (vrai Samba), `tests/b48-samba-join-live.sh` (deux contrôleurs réels, résolveur étranger), `tests/b50-samba-roles-live.sh` (rôles qui suivent le maître), `webui/tests/unit-samba.test.ts`, `webui/tests/e2e-iter65.test.ts`, `webui/tests/unit-ad-report.test.ts`, `webui/tests/e2e-iter66.test.ts`, `tests/b49-samba-import-live.sh`, `webui/tests/unit-ad-import.test.ts`, `webui/tests/e2e-iter67.test.ts`, `webui/tests/unit-samba-dns.test.ts`, `webui/tests/unit-samba-waves.test.ts`, `webui/tests/e2e-iter68.test.ts`, `webui/tests/e2e-iter69.test.ts` : voir `TESTING.md`.
