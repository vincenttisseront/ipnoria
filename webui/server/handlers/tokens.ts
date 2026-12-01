// Jetons d'API (administration) et description OpenAPI de l'API.
import { z } from 'zod'
import { audit, fail, intParam, route, routeTable } from '../utils/router'
import { one, query } from '../utils/db'
import { INTEGRATION_MAX_DAYS, INTEGRATION_RE, INTEGRATION_SCOPES, TOKEN_NAME_RE, newApiToken, roleForScopes, tokenHash } from '../utils/api-tokens'
import { cidrToString, parseCidr, parseIp } from '../utils/net'
import { installedVersion } from '../utils/selfupdate'

export const registered = true

// Jeton standard : role + expiration facultative. Jeton d'intégration : « integration » + droits nommés + périmètre (espaces, zones) + expiration OBLIGATOIRE (≤ 365 j) ;
// son rôle se déduit des droits, il ne se choisit pas.
const Create = z.object({
  name: z.string().regex(TOKEN_NAME_RE),
  role: z.enum(['viewer', 'operator']).optional(),
  expiresDays: z.number().int().min(1).max(3650).nullable(),
  integration: z.string().regex(INTEGRATION_RE).optional(),
  scopes: z.array(z.enum(INTEGRATION_SCOPES)).min(1).max(INTEGRATION_SCOPES.length).optional(),
  spaceIds: z.array(z.number().int().positive()).min(1).max(50).optional(),
  zoneIds: z.array(z.number().int().positive()).min(1).max(50).optional(),
  allowedCidrs: z.array(z.string().max(60)).max(20).optional(),
}).strict()

route('GET', '/tokens', 'admin', async () => ({
  items: await query('select id, name, prefix, role, integration, scopes, space_ids, zone_ids, allowed_cidrs::text[] as allowed_cidrs, created_by, created_at, expires_at, last_used_at, revoked_at, (revoked_at is null and (expires_at is null or expires_at > now())) as active from api_tokens order by id desc limit 200'),
}))
route('POST', '/tokens', 'admin', async (c) => {
  const b = await c.body(Create)
  const isInt = b.integration !== undefined
  if (!isInt && (b.scopes || b.spaceIds || b.zoneIds || b.allowedCidrs)) fail(400, 'integration_required')
  if (!isInt && !b.role) fail(400, 'validation')
  let role: 'viewer' | 'operator' = b.role ?? 'viewer'
  let scopes: string[] | null = null, spaceIds: number[] | null = null, zoneIds: number[] | null = null, cidrs: string[] | null = null
  if (isInt) {
    if (b.role) fail(400, 'role_not_allowed')   // le rôle d'un jeton d'intégration vient de ses droits
    if (!b.scopes || !b.spaceIds || !b.zoneIds) fail(400, 'integration_scope_required')
    if (b.expiresDays === null || b.expiresDays > INTEGRATION_MAX_DAYS) fail(400, 'integration_expiry_required', 'integration_expiry_required', { max: INTEGRATION_MAX_DAYS })
    scopes = [...new Set(b.scopes)]
    if (!scopes.includes('registrations:read')) scopes.unshift('registrations:read')   // lire sa propre portée et réconcilier est toujours permis
    spaceIds = [...new Set(b.spaceIds)]; zoneIds = [...new Set(b.zoneIds)]
    const okSpaces = (await query<any>('select id from ipam_spaces where id = any($1::int[])', [spaceIds])).length
    if (okSpaces !== spaceIds.length) fail(400, 'unknown_space')
    const okZones = (await query<any>("select id from dns_zones where id = any($1::int[]) and type = 'primary' and not disabled", [zoneIds])).length
    if (okZones !== zoneIds.length) fail(400, 'unknown_zone')
    cidrs = []
    for (const raw of b.allowedCidrs ?? []) {
      const t = raw.trim(), ipOnly = parseIp(t)   // une adresse seule vaut /32 ou /128
      const cd = parseCidr(ipOnly ? `${t}/${ipOnly.v === 4 ? 32 : 128}` : t)
      if (!cd) fail(400, 'invalid_cidr', 'invalid_cidr', { value: raw.slice(0, 60) })
      cidrs.push(cidrToString(cd))
    }
    role = roleForScopes(scopes)
  }
  if ((await one<any>('select 1 as x from api_tokens where lower(name) = lower($1) and revoked_at is null', [b.name]))) fail(409, 'token_exists')
  if ((await one<any>("select count(*)::int as n from api_tokens where revoked_at is null"))!.n >= 100) fail(409, 'too_many_tokens')
  const token = newApiToken()
  const r = (await query<any>("insert into api_tokens (name, prefix, token_hash, role, created_by, expires_at, integration, scopes, space_ids, zone_ids, allowed_cidrs) values ($1, $2, $3, $4, $5, case when $6::int is null then null else now() + make_interval(days => $6::int) end, $7, $8::text[], $9::int[], $10::int[], $11::cidr[]) returning id, expires_at",
    [b.name, token.slice(0, 8), tokenHash(token), role, c.user!.username, b.expiresDays, b.integration ?? null, scopes, spaceIds, zoneIds, cidrs]))[0]
  await audit(c, 'token_create', 'api_token', r.id, { name: b.name, role, expiresDays: b.expiresDays, ...(isInt ? { integration: b.integration, scopes, spaceIds, zoneIds, allowedCidrs: cidrs } : {}) })
  return { id: r.id, name: b.name, role, expires_at: r.expires_at, ...(isInt ? { integration: b.integration, scopes } : {}), token }   // le seul affichage du secret
})
route('DELETE', '/tokens/:id', 'admin', async (c) => {
  const id = intParam(c, 'id')
  const r = await query<any>('update api_tokens set revoked_at = now() where id = $1 and revoked_at is null returning name', [id])
  if (!r.length) fail(404, 'not_found')
  await audit(c, 'token_revoke', 'api_token', id, { name: r[0].name })
  return { revoked: true }
})

// ---- OpenAPI 3.0, générée depuis la table des routes : chemins, méthodes, rôle minimal, paramètres de chemin.
const tagOf = (p: string) => p.split('/')[1] || 'root'
route('GET', '/openapi.json', 'viewer', async () => {
  const paths: Record<string, Record<string, unknown>> = {}
  for (const r of routeTable()) {
    const path = r.path.replace(/:([a-z]+)/gi, '{$1}')
    const params = [...r.path.matchAll(/:([a-z]+)/gi)].map((m) => ({ name: m[1]!, in: 'path', required: true, schema: { type: 'string' } }))
    const op = {
      summary: `${r.method} ${path}`, tags: [tagOf(r.path)], 'x-required-role': r.role,
      ...(params.length ? { parameters: params } : {}),
      ...(r.role === 'public' ? { security: [] } : {}),
      ...(['POST', 'PUT', 'PATCH'].includes(r.method) ? { requestBody: { required: false, content: { 'application/json': { schema: { type: 'object' } } } } } : {}),
      responses: { 200: { description: 'OK' }, 400: { description: 'Requête invalide' }, ...(r.role === 'public' ? {} : { 401: { description: 'Non authentifié' }, 403: { description: 'Rôle insuffisant' } }) },
    }
    ;(paths[path] ??= {})[r.method.toLowerCase()] = op
  }
  return {
    openapi: '3.0.3',
    info: { title: 'Ipnoria API', version: installedVersion() || '0', description: 'API de la console Ipnoria. Authentification : jeton d\'API (« Authorization: Bearer ddi_… », rôle viewer ou operator) ou session de la console. Les écritures ne sont acceptées que par le nœud principal du cluster.' },
    servers: [{ url: '/api' }],
    components: { securitySchemes: { bearer: { type: 'http', scheme: 'bearer', description: 'Jeton d\'API créé dans Système → API' } } },
    security: [{ bearer: [] }],
    paths,
  }
})
