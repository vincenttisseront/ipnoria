// Jetons d'API : « ddi_ » + 40 caractères aléatoires, montré UNE SEULE fois ; seule l'empreinte SHA-256 est stockée.
// Deux familles :
//  - jeton standard : rôle viewer ou operator (jamais admin) ; il ne gère ni les comptes, ni les jetons, ni le cluster, ni les mises à jour ;
//  - jeton d'intégration (0.25.0) : réservé à /api/integration/v1, limité à des espaces IPAM, des zones DNS, des droits nommés et, au choix, des adresses
//    sources. Il ne sort jamais de ce périmètre : le routeur lui refuse toute autre route.
import { randomBytes } from 'node:crypto'
import { query } from './db'
import { sha256hex } from './auth'
import type { SessionUser } from './auth'

export const TOKEN_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/
export const INTEGRATION_RE = /^[a-z0-9][a-z0-9-]{0,30}$/
/** Droits d'un jeton d'intégration. « write » crée (réserve, confirme, ajoute des alias) ; « release » libère une réservation non confirmée. Rien ne supprime un enregistrement DNS. */
export const INTEGRATION_SCOPES = ['registrations:read', 'registrations:write', 'registrations:release'] as const
export type IntegrationScope = (typeof INTEGRATION_SCOPES)[number]
export const INTEGRATION_MAX_DAYS = 365
export const newApiToken = (): string => 'ddi_' + randomBytes(30).toString('base64url')   // 40 caractères après le préfixe
export const tokenHash = (t: string): string => sha256hex(t)

const lastTouch = new Map<number, number>()

/** Rôle porté par un jeton d'intégration : operator dès qu'il écrit (le routeur exige operator pour les écritures), sinon viewer. */
export const roleForScopes = (scopes: readonly string[]): 'viewer' | 'operator' => (scopes.some((s) => s !== 'registrations:read') ? 'operator' : 'viewer')

/** Utilisateur « jeton » pour une requête, ou null (inconnu, révoqué, expiré). */
export async function userFromApiToken(token: string): Promise<SessionUser | null> {
  const r = (await query<any>('select id, name, role, integration, scopes, space_ids, zone_ids, allowed_cidrs::text[] as allowed_cidrs from api_tokens where token_hash = $1 and revoked_at is null and (expires_at is null or expires_at > now())', [tokenHash(token)]))[0]
  if (!r) return null
  const now = Date.now()
  if (now - (lastTouch.get(r.id) ?? 0) > 60_000) {   // « dernière utilisation » : au plus une écriture par minute ; ignorée sur un secondaire (lecture seule)
    lastTouch.set(r.id, now)
    query('update api_tokens set last_used_at = now() where id = $1', [r.id]).catch(() => {})
  }
  return {
    id: -r.id, username: `token:${r.name}`, role: r.role, source: 'token', displayName: null, csrf: '', sessionId: 0,
    apiToken: { id: r.id, name: r.name, integration: r.integration ?? null, scopes: r.scopes ?? [], spaceIds: r.space_ids ?? [], zoneIds: r.zone_ids ?? [], allowedCidrs: r.allowed_cidrs ?? [] },
  }
}
