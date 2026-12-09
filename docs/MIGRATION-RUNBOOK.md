# Migration d'un AD Windows vers les contrôleurs d'Ipnoria — procédure et retour arrière

Chemin retenu : les contrôleurs d'Ipnoria **rejoignent le domaine existant**, répliquent, prennent les rôles, puis les contrôleurs Windows sont retirés.
Comptes, mots de passe, SID, stratégies, postes joints et profils ne bougent pas.

> **Statut : aucune étape n'a été essayée contre un vrai Windows.** Tout est vérifié contre Samba (bancs `b47` à `b50`). Le premier passage doit se faire
> sur un **banc ou une copie isolée** du domaine (contrôleur Windows Server 2022, un poste Windows 11), jamais d'abord en production.

## Principe du retour arrière

Tant que le **dernier contrôleur Windows** n'est pas retiré, le domaine reste complet côté Windows : chaque étape ci-dessous est réversible en
rendant les rôles et SYSVOL à un contrôleur Windows et en retirant le contrôleur d'Ipnoria. **Le point de non-retour est l'étape 8.**
Avant l'étape 1 : sauvegarde d'état du système de chaque contrôleur Windows et **instantané** (ou copie) de l'émulateur PDC.

## Avant de commencer

| Contrôle | Où |
|---|---|
| Rapport de compatibilité sans constat **bloquant** (Exchange notamment) | Migration › rapport (B1) |
| Niveau fonctionnel du domaine et de la forêt connu (2016 : Samba 4.19 ne le met en œuvre qu'en partie) | rapport |
| Réplication Windows saine (`repadmin /replsummary`), heure correcte, DNS du domaine sain | contrôleurs Windows |
| Adresse dédiée libre pour chaque contrôleur d'Ipnoria ; réseaux clients déclarés | réservation |
| Compte membre de « Domain Admins » (pas forcément `Administrator`) | demandé à chaque usage, jamais conservé |
| Postes de test : un poste Windows 11 joint, ouvert sur une session de test | banc |

## Étapes

| # | Action (console, page Contrôleur de domaine) | Vérifier | Retour arrière |
|---|---|---|---|
| 1 | **Réserver** « Rejoindre le domaine existant », puis **déployer le DNS** | `named` valide, renvoi du domaine vers les contrôleurs | Annuler la réservation, redéployer le DNS |
| 2 | **Rejoindre** (compte d'administration demandé, oublié) sur le nœud réservé | Contrôleur en service, LDAPS et Kerberos répondent ; **réplication sans échec** dans les deux sens | **Retirer** le contrôleur (rétrogradation) ; Windows n'a rien perdu |
| 3 | Laisser la réplication se stabiliser ; créer un compte de test côté Windows, le voir côté Ipnoria et inversement | Dans les deux sens en quelques secondes | idem |
| 4 | **Copier SYSVOL** depuis l'émulateur PDC (Windows) : manuelle d'abord, puis automatique | Carte SYSVOL : stratégies sans dossier = 0, droits NT conformes | « Remettre la copie précédente » ; arrêter la synchronisation |
| 5 | **Poste de test** : ouverture de session, stratégies appliquées (`gpresult`), mise à jour DNS du poste, heure | Le poste trouve un contrôleur d'Ipnoria, applique les stratégies | Retirer le DNS d'Ipnoria du poste (les contrôleurs Windows répondent encore) |
| 6 | **Contrôleurs supplémentaires** d'Ipnoria (un par nœud de données), puis RADIUS « Utiliser ce contrôleur » sur les nœuds qui servent PEAP | Réplication à trois ou plus ; PEAP d'un poste de test accepté | Retirer le contrôleur ; « Ne plus utiliser » côté RADIUS |
| 7 | **Rôles** : activer « rôles suivent le maître du cluster » ou **transférer** (compte demandé). Heure signée active sur le détenteur de l'émulateur PDC. **Dernière copie de SYSVOL avant** le transfert (faite par l'outil) | Les sept rôles chez Ipnoria ; stratégies éditables sur le détenteur de l'émulateur PDC (carte) | Retransférer les rôles à un contrôleur Windows (`ntdsutil` ou console) et **rétablir SYSVOL depuis lui** : *édité chez Ipnoria depuis le transfert = à reporter à la main* |
| 8 | **AD CS retiré d'abord** (si présent), puis rétrogradation des contrôleurs Windows **sauf le dernier**, puis le dernier : rétrogradation forcée ou arrêt définitif, puis **Retirer (disparu)** | Plus de contrôleur Windows dans l'annuaire ; `dbcheck` sans erreur ; postes toujours connectés | **Point de non-retour.** Seul retour : restauration du domaine depuis la sauvegarde d'Ipnoria ou l'instantané Windows pris avant l'étape 1 |

## Après la migration

- DHCP : options du domaine (nom, suffixe, heure des contrôleurs) pour les étendues des postes.
- Surveiller les alertes : réplication, heure, SYSVOL suspendu (le message nomme les stratégies), rôles bloqués.
- Stratégies : éditer sur le détenteur de l'émulateur PDC (carte). Après une saisie, un conflit se résout stratégie par stratégie (B3d).
- Sauvegarde du domaine avec celles de l'appliance ; archive chiffrée, car elle contient les secrets du domaine.

## Critères d'arrêt (ne pas passer à l'étape suivante)

Échec de réplication persistant ; heure des postes fausse ; stratégie non appliquée sur le poste de test ; conflit de SYSVOL non compris ;
tout message « refus » de root non expliqué. En cas de doute à l'étape 7 ou avant : revenir en arrière, rien n'est perdu.

## À valider sur le banc Windows (inconnues connues)

Jonction au niveau fonctionnel 2016 ; lecture de SYSVOL Windows par le compte machine ; heure signée côté poste ; PEAP côté poste ; reprise des rôles
d'un vrai contrôleur Windows ; nettoyage après rétrogradation forcée du dernier contrôleur ; renouvellement du certificat LDAPS par la PKI.
