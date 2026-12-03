// API d'intégration (0.25.0) : logique pure — schémas, empreinte d'idempotence, adresses sources, débit, zones, réseaux, alias, état de publication.
import { describe, expect, it } from 'vitest'
import {
  MAX_ALIASES, REF_RE, RateLimiter, aliasesBody, dnsState, hostNameProblem, ipAllowed, peerIp, planAliases, registrationSpec, resolveZone, specHash, subnetFor,
} from '../server/utils/integration'
import { INTEGRATION_SCOPES, roleForScopes } from '../server/utils/api-tokens'
import type { AliasRec } from '../server/utils/aliases'

const parse = (v: unknown) => registrationSpec.safeParse(v)
const ok = (v: unknown) => { const r = parse(v); if (!r.success) throw new Error(JSON.stringify(r.error.issues)); return r.data }
const base = { hostname: 'web01', zone: 'lab.example.test', ip: '192.0.2.10' }

describe('schéma d\'une demande', () => {
  it('exige une adresse ou un réseau', () => {
    expect(parse({ hostname: 'web01', zone: 'lab.example.test' }).success).toBe(false)
    expect(parse({ ...base, ip: undefined, subnet: '192.0.2.0/24' }).success).toBe(true)
    expect(parse({ ...base, ip: undefined, subnet: 7 }).success).toBe(true)
  })
  it('refuse tout champ inconnu (aucun réglage technique caché)', () => {
    for (const extra of [{ view: 3 }, { rdata: 'x' }, { type: 'CNAME' }, { force: true }]) expect(parse({ ...base, ...extra }).success).toBe(false)
  })
  it('normalise le nom d\'hôte et refuse un nom invalide', () => {
    expect(ok({ ...base, hostname: '  WEB01 ' }).hostname).toBe('web01')
    for (const h of ['web 01', '-web', 'web_01', 'a'.repeat(64), '', 'we.b']) expect(parse({ ...base, hostname: h }).success, h).toBe(false)
  })
  it('refuse une adresse ou un réseau mal formés', () => {
    expect(parse({ ...base, ip: '999.1.1.1' }).success).toBe(false)
    expect(parse({ ...base, ip: undefined, subnet: 'pas-un-reseau' }).success).toBe(false)
    expect(parse({ ...base, ip: '2001:db8::10' }).success).toBe(true)
  })
  it('borne les alias, le TTL et le commentaire ; « confirm » vaut faux par défaut', () => {
    const many = Array.from({ length: MAX_ALIASES + 1 }, (_, i) => ({ name: `a${i}` }))
    expect(parse({ ...base, aliases: many }).success).toBe(false)
    expect(parse({ ...base, aliases: many.slice(0, MAX_ALIASES) }).success).toBe(true)
    expect(parse({ ...base, ttl: -1 }).success).toBe(false)
    expect(parse({ ...base, ttl: 2147483648 }).success).toBe(false)
    expect(parse({ ...base, comment: 'x'.repeat(201) }).success).toBe(false)
    expect(ok(base).confirm).toBe(false)
    expect(ok(base).aliases).toEqual([])
  })
  it('un alias ne porte ni type ni cible : seulement un nom et un TTL', () => {
    expect(parse({ ...base, aliases: [{ name: 'www', target: 'x.example.test' }] }).success).toBe(false)
    expect(ok({ ...base, aliases: [{ name: ' WWW ', ttl: 60 }] }).aliases).toEqual([{ name: 'www', ttl: 60 }])
    expect(aliasesBody.safeParse({ aliases: [] }).success).toBe(false)
  })
  it('référence externe : motif sûr (pas de /, d\'espace ni de point initial)', () => {
    for (const r of ['dep-42.web01', 'rl:job:7', 'A1']) expect(REF_RE.test(r), r).toBe(true)
    for (const r of ['', '.x', '-x', 'a/b', 'a b', '../x', 'a'.repeat(129)]) expect(REF_RE.test(r), r).toBe(false)
  })
})

describe('empreinte d\'idempotence', () => {
  it('ne dépend ni de « confirm », ni de l\'ordre des alias, ni de la casse, ni du point final de la zone', () => {
    const a = ok({ ...base, aliases: [{ name: 'www' }, { name: 'api' }] })
    const b = ok({ ...base, zone: 'LAB.example.test.', aliases: [{ name: 'api.' }, { name: 'WWW' }], confirm: true })
    expect(specHash(b)).toBe(specHash(a))
  })
  it('normalise l\'adresse IPv6', () => {
    expect(specHash(ok({ ...base, ip: '2001:0db8::0010' }))).toBe(specHash(ok({ ...base, ip: '2001:db8::10' })))
  })
  it('change dès que la demande change', () => {
    const h = specHash(ok(base))
    for (const v of [{ hostname: 'web02' }, { ip: '192.0.2.11' }, { zone: 'autre.example.test' }, { ttl: 60 }, { comment: 'x' }, { aliases: [{ name: 'www' }] }, { aliases: [{ name: 'www', ttl: 30 }] }]) {
      expect(specHash(ok({ ...base, ...v })), JSON.stringify(v)).not.toBe(h)
    }
    expect(specHash(ok({ ...base, ip: undefined, subnet: '192.0.2.0/24' }))).not.toBe(h)
  })
})

describe('adresse source d\'un jeton', () => {
  it('liste vide : aucune restriction', () => { expect(ipAllowed('203.0.113.9', [])).toBe(true); expect(ipAllowed(null, [])).toBe(true) })
  it('IPv4 dans un réseau, adresse seule, IPv4 « mappée »', () => {
    expect(ipAllowed('192.0.2.77', ['192.0.2.0/24'])).toBe(true)
    expect(ipAllowed('192.0.3.1', ['192.0.2.0/24'])).toBe(false)
    expect(ipAllowed('192.0.2.5', ['192.0.2.5/32'])).toBe(true)
    expect(ipAllowed('::ffff:192.0.2.77', ['192.0.2.0/24'])).toBe(true)
    expect(peerIp('::FFFF:192.0.2.77')).toBe('192.0.2.77')
  })
  it('IPv6 et plusieurs réseaux', () => {
    expect(ipAllowed('2001:db8::5', ['198.51.100.0/24', '2001:db8::/32'])).toBe(true)
    expect(ipAllowed('2001:db9::5', ['2001:db8::/32'])).toBe(false)
  })
  it('adresse inconnue ou illisible avec restriction : refus (jamais d\'ouverture par défaut)', () => {
    expect(ipAllowed(null, ['192.0.2.0/24'])).toBe(false)
    expect(ipAllowed('pas-une-ip', ['192.0.2.0/24'])).toBe(false)
    expect(ipAllowed('192.0.2.1', ['réseau-illisible'])).toBe(false)
  })
})

describe('limitation de débit', () => {
  it('laisse passer `max` requêtes par fenêtre, puis indique l\'attente, puis repart', () => {
    let t = 1_000_000; const rl = new RateLimiter(3, 60_000, () => t)
    expect([rl.hit(1), rl.hit(1), rl.hit(1)]).toEqual([0, 0, 0])
    expect(rl.hit(1)).toBe(60)
    t += 30_000; expect(rl.hit(1)).toBe(30)
    t += 30_000; expect(rl.hit(1)).toBe(0)
  })
  it('compte chaque jeton séparément', () => {
    const rl = new RateLimiter(1, 60_000, () => 5)
    expect(rl.hit(1)).toBe(0); expect(rl.hit(1)).toBeGreaterThan(0); expect(rl.hit(2)).toBe(0)
  })
})

describe('zones et réseaux permis', () => {
  const zones = [{ id: 1, name: 'lab.example.test', view: null }, { id: 2, name: 'apps.example.test', view: null }, { id: 3, name: 'dup.example.test', view: 1 }, { id: 4, name: 'dup.example.test', view: 2 }]
  it('zone par identifiant ou par nom (casse et point final ignorés)', () => {
    expect(resolveZone(2, zones)).toMatchObject({ id: 2 })
    expect(resolveZone('LAB.example.test.', zones)).toMatchObject({ id: 1 })
    expect(resolveZone(99, zones)).toBeNull()
    expect(resolveZone('autre.example.test', zones)).toBeNull()
  })
  it('deux vues portant le même nom : ambigu, jamais un choix silencieux', () => {
    expect(resolveZone('dup.example.test', zones)).toBe('ambiguous')
    expect(resolveZone(3, zones)).toMatchObject({ id: 3 })
  })
  it('réseau le plus précis, jamais un conteneur, jamais hors des réseaux permis', () => {
    const subs = [{ id: 1, cidr: '192.0.2.0/24', kind: 'subnet' }, { id: 2, cidr: '192.0.2.0/25', kind: 'subnet' }, { id: 3, cidr: '192.0.0.0/16', kind: 'container' }, { id: 4, cidr: '2001:db8::/64', kind: 'subnet' }]
    expect(subnetFor('192.0.2.10', subs)?.id).toBe(2)
    expect(subnetFor('192.0.2.200', subs)?.id).toBe(1)
    expect(subnetFor('192.0.9.9', subs)).toBeNull()
    expect(subnetFor('2001:db8::7', subs)?.id).toBe(4)
    expect(subnetFor('198.51.100.1', subs)).toBeNull()
  })
})

describe('nom de l\'hôte', () => {
  it('refuse un nom déjà porté par une adresse ou un alias, ignore ce que la référence a elle-même créé', () => {
    expect(hostNameProblem([], 'web01')).toBeNull()
    expect(hostNameProblem([{ id: 1, name: 'web01', type: 'A' }], 'web01')).toBe('name_taken')
    expect(hostNameProblem([{ id: 1, name: 'WEB01', type: 'AAAA' }], 'web01')).toBe('name_taken')
    expect(hostNameProblem([{ id: 2, name: 'web01', type: 'CNAME' }], 'web01')).toBe('cname_conflict')
    expect(hostNameProblem([{ id: 1, name: 'web01', type: 'A' }], 'web01', new Set([1]))).toBeNull()
    expect(hostNameProblem([{ id: 1, name: 'autre', type: 'A' }, { id: 2, name: 'web01', type: 'TXT' }], 'web01')).toBeNull()
  })
})

describe('plan des alias', () => {
  const lab = { id: 1, name: 'lab.example.test', view: null as number | null }
  const apps = { id: 2, name: 'apps.example.test', view: null as number | null }
  const other = { id: 5, name: 'autre.example.test', view: 9 as number | null }
  const host = { fqdn: 'web01.lab.example.test', zone: lab }
  const run = (aliases: Array<{ name: string; ttl?: number | null }>, o: { existing?: Record<number, Array<{ id: number; name: string; type: string }>>; cnames?: AliasRec[]; ttl?: number | null; zones?: typeof lab[] } = {}) =>
    planAliases({ host, aliases, zones: o.zones ?? [lab, apps, other], defaultTtl: o.ttl ?? null, existing: (z) => o.existing?.[z] ?? [], cnames: o.cnames ?? [] })

  it('un nom court se place dans la zone de l\'hôte, un nom pointé dans la zone permise la plus précise', () => {
    const r = run([{ name: 'www' }, { name: 'api.apps.example.test' }])
    expect(r.errors).toEqual([])
    expect(r.plan.map((p) => [p.fqdn, p.zoneId, p.name])).toEqual([['www.lab.example.test', 1, 'www'], ['api.apps.example.test', 2, 'api']])
  })
  it('TTL : celui de l\'alias, sinon celui de la demande, sinon aucun', () => {
    expect(run([{ name: 'a', ttl: 30 }, { name: 'b' }], { ttl: 120 }).plan.map((p) => p.ttl)).toEqual([30, 120])
    expect(run([{ name: 'a' }]).plan[0]!.ttl).toBeNull()
  })
  it('refuse une zone hors du périmètre du jeton, ou d\'une autre vue', () => {
    expect(run([{ name: 'x.inconnue.test' }]).errors).toEqual([{ name: 'x.inconnue.test', code: 'alias_zone_not_allowed' }])
    expect(run([{ name: 'x.autre.example.test' }]).errors[0]!.code).toBe('alias_zone_not_allowed')   // autre vue : jamais mélangée
    expect(run([{ name: 'x.apps.example.test' }], { zones: [lab] }).errors[0]!.code).toBe('alias_zone_not_allowed')
  })
  it('refuse le sommet de zone, le joker, un doublon et un nom protégé', () => {
    expect(run([{ name: 'lab.example.test' }]).errors[0]!.code).toBe('cname_apex')
    expect(run([{ name: '*.lab.example.test' }]).errors[0]!.code).toBe('alias_wildcard')
    expect(run([{ name: 'www' }, { name: 'www.lab.example.test' }]).errors).toEqual([{ name: 'www.lab.example.test', code: 'alias_duplicate' }])
    expect(run([{ name: '_msdcs.lab.example.test' }]).errors[0]!.code).toBe('protected_name')
  })
  it('refuse un alias égal à l\'hôte et une boucle de CNAME', () => {
    expect(run([{ name: 'web01' }]).errors[0]!.code).toBe('cname_self')
    const loop: AliasRec[] = [{ id: 9, zoneId: 1, zone: 'lab.example.test', view: null, name: 'web01', rdata: 'www.lab.example.test.', ttl: null, comment: null, disabled: false, protected: false }]
    expect(run([{ name: 'www' }], { cnames: loop }).errors[0]!.code).toBe('cname_loop')
  })
  it('refuse un nom déjà occupé dans sa zone, quel que soit le type', () => {
    expect(run([{ name: 'www' }], { existing: { 1: [{ id: 3, name: 'www', type: 'A' }] } }).errors[0]!.code).toBe('cname_conflict')
    expect(run([{ name: 'www' }], { existing: { 1: [{ id: 3, name: 'WWW', type: 'CNAME' }] } }).errors[0]!.code).toBe('cname_conflict')
    expect(run([{ name: 'www' }], { existing: { 2: [{ id: 3, name: 'www', type: 'A' }] } }).errors).toEqual([])   // une autre zone n'est pas concernée
  })
  it('rend toutes les erreurs, pas seulement la première, et garde les alias valides', () => {
    const r = run([{ name: 'ok' }, { name: 'web01' }, { name: 'x.inconnue.test' }])
    expect(r.plan.map((p) => p.name)).toEqual(['ok'])
    expect(r.errors.map((e) => e.code)).toEqual(['cname_self', 'alias_zone_not_allowed'])
  })
})

describe('état de publication et droits', () => {
  it('« confirmé » ne veut pas dire « résolu » : tant qu\'une zone est à déployer, rien n\'est servi', () => {
    expect(dnsState('reserved', false)).toBe('not_published')
    expect(dnsState('released', true)).toBe('not_published')
    expect(dnsState('confirmed', true)).toBe('pending_deploy')
    expect(dnsState('confirmed', false)).toBe('published')
  })
  it('le rôle d\'un jeton d\'intégration vient de ses droits', () => {
    expect(INTEGRATION_SCOPES).toEqual(['registrations:read', 'registrations:write', 'registrations:release'])
    expect(roleForScopes(['registrations:read'])).toBe('viewer')
    expect(roleForScopes(['registrations:read', 'registrations:write'])).toBe('operator')
    expect(roleForScopes(['registrations:release'])).toBe('operator')
  })
})
