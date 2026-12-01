// Description OpenAPI 3.0 de l'API d'intégration (/api/integration/v1), produite à partir des MÊMES schémas zod que la validation : pas de dérive possible.
import { z } from 'zod'
import { MAX_ALIASES, REF_RE, aliasInput, aliasesBody, registrationSpec } from './integration'

const js = (schema: z.ZodType) => {
  const { $schema, ...rest } = z.toJSONSchema(schema, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>
  void $schema
  return rest
}
const refParam = { name: 'ref', in: 'path', required: true, description: 'Référence externe : identifiant stable choisi par l\'appelant ; c\'est la clé d\'idempotence.', schema: { type: 'string', pattern: REF_RE.source, maxLength: 128 } }
const problems = { type: 'object', properties: { data: { type: 'object', properties: { code: { type: 'string' }, problems: { type: 'array', items: { type: 'object', properties: { code: { type: 'string' }, field: { type: 'string' }, name: { type: 'string' }, pattern: { type: 'string' } } } } } } } }
const err = (description: string) => ({ description, content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } })
const ok = (description: string, ref = 'Registration') => ({ description, content: { 'application/json': { schema: { $ref: `#/components/schemas/${ref}` } } } })
const body = (ref: string) => ({ required: true, content: { 'application/json': { schema: { $ref: `#/components/schemas/${ref}` } } } })
const common = { 401: err('Jeton absent, invalide, révoqué ou expiré'), 403: err('Droit manquant, hors portée, ou adresse source refusée'), 429: err('Trop de requêtes (en-tête Retry-After)'), 503: err('Nœud secondaire du cluster : les écritures ne sont acceptées que par le nœud principal') }

export function openApiDocument(version: string) {
  return {
    openapi: '3.0.3',
    info: {
      title: 'Ipnoria — API d\'intégration', version: `1 (Ipnoria ${version})`,
      description: [
        'Enregistrer un hôte (nom + adresse IP + PTR + alias CNAME) depuis un outil externe, de façon atomique et idempotente.',
        'Authentification : jeton d\'intégration (« Authorization: Bearer ddi_… »), créé dans Système → API ; limité à des espaces IPAM, des zones DNS et des droits nommés.',
        'Cycle : PUT (réserve, ou réserve et confirme avec confirm=true) → POST …/confirm → POST …/aliases (ajout seulement). DELETE libère une réservation NON confirmée.',
        'Un enregistrement confirmé n\'est servi qu\'une fois sa zone déployée : lire dns.state (not_published → pending_deploy → published).',
        'Aucune route ne supprime ni ne modifie un enregistrement DNS.',
      ].join(' '),
    },
    servers: [{ url: '/api' }],
    security: [{ bearer: [] }],
    components: {
      securitySchemes: { bearer: { type: 'http', scheme: 'bearer' } },
      schemas: {
        Error: { ...problems, description: 'Corps d\'erreur : data.code est stable ; data.problems liste chaque refus d\'une demande.' },
        RegistrationSpec: js(registrationSpec),
        Alias: js(aliasInput),
        AliasesBody: js(aliasesBody),
        Registration: {
          type: 'object',
          properties: {
            ref: { type: 'string' }, state: { type: 'string', enum: ['reserved', 'confirmed', 'released'] }, replayed: { type: 'boolean' },
            host: { type: 'object', properties: { fqdn: { type: 'string' }, ip: { type: 'string' }, zone: { type: 'string' }, zoneId: { type: 'integer' }, subnet: { type: 'string' }, subnetId: { type: 'integer' }, addressId: { type: 'integer', nullable: true } } },
            records: { type: 'array', items: { type: 'object', properties: { id: { type: 'integer' }, type: { type: 'string', enum: ['A', 'AAAA', 'PTR', 'CNAME'] }, fqdn: { type: 'string' }, value: { type: 'string' }, ttl: { type: 'integer', nullable: true }, zone: { type: 'string' } } } },
            aliases: { type: 'array', items: { type: 'object', properties: { fqdn: { type: 'string' }, ttl: { type: 'integer', nullable: true }, state: { type: 'string', enum: ['planned', 'created'] } } } },
            ptr: { type: 'string', nullable: true, enum: ['created', 'no_reverse_zone'] },
            dns: { type: 'object', properties: { state: { type: 'string', enum: ['not_published', 'pending_deploy', 'published'] }, zones: { type: 'array', items: { type: 'string' } } } },
            apply: { type: 'object', description: 'Présent seulement si le déploiement automatique est activé.', properties: { attempted: { type: 'boolean' }, deployed: { type: 'boolean' }, error: { type: 'string' } } },
            createdAt: { type: 'string', format: 'date-time' }, confirmedAt: { type: 'string', format: 'date-time', nullable: true }, releasedAt: { type: 'string', format: 'date-time', nullable: true },
          },
        },
        Preview: { type: 'object', properties: { ok: { type: 'boolean' }, written: { type: 'boolean', description: 'Toujours faux : un aperçu n\'écrit rien.' }, problems: { type: 'array', items: { type: 'object' } }, plan: { type: 'object', nullable: true }, replay: { type: 'object', nullable: true } } },
      },
    },
    paths: {
      '/integration/v1/capabilities': { get: { summary: 'Capacités, portée du jeton et limites (sert de test de connexion)', responses: { 200: { description: 'OK' }, ...common } } },
      '/integration/v1/zones': { get: { summary: 'Zones DNS où le jeton peut écrire', responses: { 200: { description: 'OK' }, ...common } } },
      '/integration/v1/subnets': { get: { summary: 'Réseaux IPAM où le jeton peut réserver', responses: { 200: { description: 'OK' }, ...common } } },
      '/integration/v1/preview': { post: { summary: 'Aperçu sans écriture : adresse proposée, enregistrements prévus, refus', requestBody: body('RegistrationSpec'), responses: { 200: ok('Analyse (ok=false si un refus est prévu)', 'Preview'), ...common } } },
      '/integration/v1/registrations': { get: { summary: 'Réservations de cette intégration', parameters: [{ name: 'state', in: 'query', schema: { type: 'string', enum: ['reserved', 'confirmed', 'released'] } }, { name: 'limit', in: 'query', schema: { type: 'integer', maximum: 500 } }, { name: 'offset', in: 'query', schema: { type: 'integer' } }], responses: { 200: { description: 'OK' }, ...common } } },
      '/integration/v1/registrations/{ref}': {
        parameters: [refParam],
        get: { summary: 'Lire une réservation (réconciliation après un résultat incertain)', responses: { 200: ok('OK'), 404: err('Référence inconnue'), ...common } },
        put: { summary: 'Réserver (et, avec confirm=true, confirmer) : idempotent', description: `Même demande rejouée : 200, replayed=true. Autre demande sous la même référence : 409 ref_conflict. Au plus ${MAX_ALIASES} alias.`, requestBody: body('RegistrationSpec'), responses: { 201: ok('Créée'), 200: ok('Rejeu'), 400: err('Demande invalide'), 409: err('Conflit (adresse, nom, alias, référence)'), ...common } },
        delete: { summary: 'Libérer une réservation non confirmée (droit registrations:release)', responses: { 200: ok('Libérée'), 409: err('registration_confirmed : une confirmation ne se défait pas par cette API'), ...common } },
      },
      '/integration/v1/registrations/{ref}/confirm': { parameters: [refParam], post: { summary: 'Créer A/AAAA, PTR et CNAME en un seul commit', responses: { 200: ok('Confirmée'), 404: err('Référence inconnue'), 409: err('Conflit avec l\'existant'), ...common } } },
      '/integration/v1/registrations/{ref}/aliases': { parameters: [refParam], post: { summary: 'Ajouter des alias (jamais de retrait ; un alias déjà connu est un rejeu)', requestBody: body('AliasesBody'), responses: { 200: ok('OK'), 404: err('Référence inconnue'), 409: err('Conflit'), ...common } } },
    },
  }
}
