# API d'intégration (`/api/integration/v1`)

Pour qu'un outil externe — un orchestrateur de déploiement comme Rackloom, un pipeline, un script — **complète un déploiement par un enregistrement d'hôte** : nom, adresse IP, PTR et alias (CNAME) utiles au serveur ou à l'application. L'outil décrit le résultat voulu ; Ipnoria choisit l'adresse, les enregistrements et leurs zones, dans le périmètre que l'administrateur a donné au jeton.

Description exacte et à jour : `GET /api/integration/v1/openapi.json` (produite à partir des schémas de validation).

## 1. Principes

| Principe | Conséquence |
|---|---|
| **Idempotent** | Chaque enregistrement porte une *référence externe* choisie par l'appelant (`[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`, p. ex. `dep-1042.web01`). La même demande rejouée donne le même résultat, sans rien créer de plus. |
| **Atomique** | A/AAAA, PTR et CNAME sont créés dans **une seule transaction**. Un refus ne laisse rien derrière lui : ni enregistrement, ni adresse réservée. |
| **Additif** | Aucune route ne modifie ni ne supprime un enregistrement DNS. Les alias s'ajoutent, ne se retirent pas. Une confirmation ne se défait pas par cette API. |
| **Confiné** | Le jeton ne voit et n'écrit que dans ses espaces IPAM et ses zones DNS. Hors périmètre : refus net, sans révéler ce qui existe ailleurs. |
| **Honnête** | « Confirmé » ne veut pas dire « résolu » : lire `dns.state` (§5). |

## 2. Jeton d'intégration

*Système → API → Nouveau jeton → Jeton d'intégration* (administrateur), ou `POST /api/tokens` :

```json
{ "name": "rackloom-lab", "integration": "rackloom",
  "scopes": ["registrations:read", "registrations:write", "registrations:release"],
  "spaceIds": [1], "zoneIds": [3, 4], "allowedCidrs": ["192.0.2.0/24"], "expiresDays": 90 }
```

- **Droits** : `registrations:read` (toujours accordé), `registrations:write` (réserver, confirmer, ajouter des alias), `registrations:release` (libérer une réservation non confirmée). Le rôle du jeton se déduit des droits ; il ne se choisit pas.
- **Périmètre** : au moins un espace IPAM et une zone DNS **primaire** active. Un nom pointé dans une demande d'alias ne sort jamais de ces zones, ni de la vue DNS de l'hôte.
- **Adresses sources** (facultatif) : une adresse ou un réseau par ligne. Vide = toutes. Elle est lue sur la connexion TCP ; **`X-Forwarded-For` n'est jamais pris en compte**. Si un reverse proxy est un jour placé devant la console, cette restriction verrait l'adresse du proxy : ne l'employer qu'après avoir vérifié ce que la console voit.
- **Expiration obligatoire**, 365 jours au plus. Le secret (`ddi_…`) n'est affiché qu'une fois ; seule son empreinte SHA-256 est conservée.
- Le routeur interdit à ce jeton **toute route hors `/api/integration/`**. À l'inverse, un jeton ordinaire ou une session (même administrateur) reçoit 403 `integration_token_required` sur l'API d'intégration.
- Débit : 240 requêtes par minute et par jeton (`DDI_INTEGRATION_RATE`, 10 au minimum) ; au-delà, 429 avec `Retry-After`. Le compteur est propre à chaque nœud.

## 3. Routes

| Méthode et chemin | Droit | Rôle |
|---|---|---|
| `GET /capabilities` | read | Portée du jeton, limites, fonctions ; sert de **test de connexion**. |
| `GET /zones`, `GET /subnets` | read | Zones et réseaux où le jeton peut écrire (`pending_deploy` par zone). |
| `POST /preview` | read | Aperçu **sans écriture** : adresse proposée, enregistrements prévus, tous les refus. |
| `PUT /registrations/{ref}` | write | Réserve ; avec `"confirm": true`, réserve **et** confirme. Idempotent. |
| `POST /registrations/{ref}/confirm` | write | Crée A/AAAA, PTR et CNAME. Rejouable. |
| `POST /registrations/{ref}/aliases` | write | Ajoute des alias (jamais de retrait). Un alias déjà connu est un rejeu. |
| `GET /registrations/{ref}`, `GET /registrations` | read | État d'une référence (réconciliation) ; liste filtrable (`state`, `limit`, `offset`). |
| `DELETE /registrations/{ref}` | release | Libère une réservation **non confirmée**. |
| `GET /openapi.json` | read | Description OpenAPI 3.0. |

Toutes les écritures (y compris `POST /preview`) sont servies par le **nœud principal** d'un cluster ; un secondaire répond 503 `replica`.

### Corps d'une demande

```json
{
  "hostname": "web01",
  "zone": "lab.example.test",
  "subnet": "192.0.2.0/24",
  "aliases": [ { "name": "www" }, { "name": "api.apps.example.test", "ttl": 120 } ],
  "ttl": 300,
  "comment": "déploiement 1042",
  "confirm": true
}
```

- `zone` : nom ou identifiant ; si deux vues portent le même nom, la demande est refusée (400 `zone_ambiguous`) — utiliser l'identifiant.
- **Adresse** : `subnet` (identifiant ou CIDR) → Ipnoria attribue la première adresse libre (jamais la passerelle ni une plage DHCP) ; ou `ip` → adresse donnée (avec `subnet` facultatif). Au moins l'un des deux.
- **Alias** : un nom **court** se place dans la zone de l'hôte ; un nom **pointé** est un nom complet, rangé dans la zone permise la plus précise (même vue). 32 alias au plus par hôte. Ni joker, ni sommet de zone, ni nom protégé.
- **Aucun champ technique** : type d'enregistrement, valeur, vue, serveur… sont refusés (400, le schéma est strict).

### Réponse

```json
{ "ref": "dep-1042.web01", "state": "confirmed", "replayed": false,
  "host": { "fqdn": "web01.lab.example.test", "ip": "192.0.2.10", "zone": "lab.example.test", "subnet": "192.0.2.0/24" },
  "records": [ { "type": "A", "fqdn": "web01.lab.example.test", "value": "192.0.2.10" },
               { "type": "PTR", "fqdn": "10.2.0.192.in-addr.arpa", "value": "web01.lab.example.test" },
               { "type": "CNAME", "fqdn": "www.lab.example.test", "value": "web01.lab.example.test" } ],
  "aliases": [ { "fqdn": "www.lab.example.test", "ttl": 300, "state": "created" } ],
  "ptr": "created",
  "dns": { "state": "pending_deploy", "zones": ["2.0.192.in-addr.arpa", "lab.example.test"] } }
```

`ptr` vaut `no_reverse_zone` quand aucune zone inverse n'existe : l'hôte et ses alias sont créés, sans PTR.

## 4. Cycle d'une référence

```
          PUT                    confirm                 (aucune sortie)
(absente) ───▶ reserved ─────────────────▶ confirmed
                  │ DELETE
                  ▼
               released   (la référence est close : 409 ref_released)
```

- **`reserved`** : l'adresse est « réservée » dans l'IPAM, **aucun enregistrement DNS** n'existe. Les alias demandés sont `planned`.
- **`confirmed`** : adresse « utilisée », A/AAAA, PTR et CNAME créés. Seuls des alias supplémentaires peuvent encore s'ajouter.
- **`released`** : adresse rendue, référence close. Une réservation confirmée ne peut pas être libérée par l'API (409 `registration_confirmed`) : les enregistrements sont peut-être déjà servis, un humain les retire dans la console.

**Idempotence.** Même référence et même demande (hors `confirm`, ordre et casse des alias, point final de la zone, forme de l'IPv6) : 200 `replayed: true`. Autre demande : 409 `ref_conflict`. Une demande identique avec `confirm: true` après une réservation confirme.

**Résultat incertain** (délai dépassé, coupure) : relire `GET /registrations/{ref}` ; 404 = rien n'a été créé, le rejeu est sûr. Rejouer le même `PUT` est toujours sûr.

## 5. Publication DNS : `dns.state`

Une zone modifiée reste « à déployer » jusqu'au déploiement de la configuration. Un enregistrement n'est servi qu'après.

| `dns.state` | Sens |
|---|---|
| `not_published` | Réservation : rien n'est écrit en DNS. |
| `pending_deploy` | Confirmé, mais au moins une zone concernée n'est pas encore déployée : **pas encore résolu**. |
| `published` | Confirmé et toutes les zones sont déployées. |

L'outil appelant doit lire cet état avant de dire qu'un service est prêt. Le déploiement se fait comme d'habitude (console, *Système → Appliquer*). Option d'administrateur, **désactivée par défaut** (`PUT /api/integration/settings {"autoApply": true}`, ou l'interrupteur de l'écran API) : chaque confirmation déclenche un déploiement, audité comme tel, et la réponse porte `apply: { attempted, deployed }`. Un échec de déploiement n'annule jamais l'enregistrement. Attention : un déploiement publie **aussi** toute autre modification en attente.

## 6. Codes d'erreur

Corps : `{ "data": { "code": "…", "problems": [ { "code", "field", "name"? } ] } }`. Tous les refus d'une demande sont listés dans `problems`.

| Statut | Codes |
|---|---|
| 400 | `validation`, `invalid_ref`, `zone_ambiguous`, `ip_not_in_subnet`, `hostname_rule` (`pattern`), `name_invalid`, `alias_wildcard`, `cname_apex`, `alias_duplicate`, `cname_self`, `too_many_aliases`, `container_no_addresses`, `ipv4_only`, `invalid_query` |
| 401 | `unauthenticated`, `invalid_token` (inconnu, révoqué ou expiré) |
| 403 | `integration_token_required`, `scope_denied`, `ip_not_allowed`, `out_of_scope`, `zone_not_allowed`, `subnet_not_allowed`, `ip_not_in_scope`, `alias_zone_not_allowed`, `protected_name` |
| 404 | `not_found` |
| 409 | `ref_conflict`, `ref_released`, `registration_confirmed`, `invalid_state`, `name_taken`, `cname_conflict`, `ip_in_use`, `ptr_taken`, `cname_loop`, `cname_chain_too_long`, `subnet_full` |
| 429 | `rate_limited` (`Retry-After`) |
| 503 | `replica` (nœud secondaire) |

## 7. Sécurité et audit

- Chaque écriture est auditée sous `token:<nom>` : `integration.reserve`, `integration.confirm`, `integration.aliases`, `integration.release`, et `config_deploy` quand le déploiement automatique agit. Aucun secret n'y figure.
- Les adresses créées portent `source = 'integration'` et `external_id = <référence>` ; le nettoyage d'un import (NetBox) ne vise que ses propres entrées, jamais celles-ci.
- Les noms d'hôte respectent la règle de nommage du réseau (motif du VLAN ou du gabarit).
- Révoquer le jeton (*Système → API*) coupe l'accès immédiatement.

## 8. Exemple

```sh
TOKEN=ddi_…            # jeton d'intégration
API=https://ipnoria.example.test/api/integration/v1

curl -sS -H "Authorization: Bearer $TOKEN" $API/capabilities

curl -sS -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  $API/registrations/dep-1042.web01 \
  -d '{"hostname":"web01","zone":"lab.example.test","subnet":"192.0.2.0/24","aliases":[{"name":"www"}],"confirm":true}'
```

## 9. Niveau de preuve

Testé localement (serveur construit, PostgreSQL réel) : `unit-integration` et `e2e-iter64`. Dans l'e2e, le déploiement de configuration est exercé avec de simples validateurs « toujours vrais » quand BIND et Kea sont absents de la machine de test ; avec les vrais outils ils sont utilisés tels quels. **Non vérifié** : comportement en cluster (secondaire → 503 `replica` repose sur le contrôle existant du routeur) et avec un reverse proxy devant la console.
