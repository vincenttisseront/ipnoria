// Bout en bout (serveur CONSTRUIT, PostgreSQL réel) : 0.25.0 — API d'intégration (/api/integration/v1).
// Jetons confinés (périmètre, droits, adresses sources, expiration), réservation puis confirmation (A + PTR + CNAME en un commit), idempotence et rejeu,
// attributions simultanées, conflits atomiques, ajout d'alias, libération, état de publication DNS, déploiement automatique, débit, audit sans secret.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

process.env.DDI_SECRET_KEY = 'cle-secrete-de-test-0123456789abcdefghij'; process.env.DDI_TEST_MODE = '1'; process.env.DDI_PBKDF2_ITERATIONS = '2000'

const PORT = 3493, BASE = `http://127.0.0.1:${PORT}`
const DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const RATE = 5000, LOW_RATE = 10, PORT2 = 3494   // débit large pour la suite ; un second serveur, à débit minimal, sert au test du 429
const TMP = mkdtempSync(join(tmpdir(), 'ddi-s64-'))
// Hors machine de production, BIND et Kea peuvent manquer : le chemin de déploiement est alors exercé avec de simples validateurs « toujours vrais ».
// Le test le dit (STUBBED) ; avec les vrais outils (CI, appliance), ils sont utilisés tels quels.
const hasBin = (b: string) => spawnSync('sh', ['-c', `command -v ${b}`]).status === 0
const STUBBED = !(hasBin('named-checkzone') && hasBin('named-checkconf') && hasBin('kea-dhcp4'))
let srv: ChildProcess, srv2: ChildProcess | undefined, db: pg.Client, srvLog = ''

class Client {
  cookie = ''; csrf = ''
  async req(method: string, path: string, body?: unknown) {
    const headers: Record<string, string> = { cookie: this.cookie }
    if (body !== undefined) headers['content-type'] = 'application/json'
    if (method !== 'GET' && this.csrf) headers['x-csrf-token'] = this.csrf
    const r = await fetch(BASE + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' })
    for (const c of r.headers.getSetCookie?.() ?? []) { const kv = c.split(';')[0]!; if (kv.startsWith('ddi_session=')) this.cookie = kv }
    const text = await r.text(); let json: any = null; try { json = JSON.parse(text) } catch { /* texte */ }
    return { status: r.status, json, text, headers: r.headers }
  }
  get = (p: string) => this.req('GET', p); post = (p: string, b: unknown = {}) => this.req('POST', p, b); put = (p: string, b: unknown) => this.req('PUT', p, b); del = (p: string) => this.req('DELETE', p)
  async login(u: string, p: string) { const r = await this.post('/api/auth/login', { username: u, password: p }); if (r.status === 200) this.csrf = r.json.csrf; return r }
}
/** Appelant par jeton (aucun cookie, aucun CSRF) : c'est ainsi qu'un outil externe parle à l'API. */
class Api {
  constructor(public token: string, public extra: Record<string, string> = {}) {}
  async req(method: string, path: string, body?: unknown) {
    const headers: Record<string, string> = { authorization: `Bearer ${this.token}`, ...this.extra }
    if (body !== undefined) headers['content-type'] = 'application/json'
    const r = await fetch(BASE + '/api/integration/v1' + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
    const text = await r.text(); let json: any = null; try { json = JSON.parse(text) } catch { /* texte */ }
    return { status: r.status, json, text, headers: r.headers }
  }
  raw = async (method: string, path: string) => (await fetch(BASE + path, { method, headers: { authorization: `Bearer ${this.token}` } })).status
  get = (p: string) => this.req('GET', p); post = (p: string, b: unknown = {}) => this.req('POST', p, b); put = (p: string, b: unknown) => this.req('PUT', p, b); del = (p: string) => this.req('DELETE', p)
}
const code = (r: { status: number; json: any; text?: string }, status: number, c: string) => expect([r.status, r.json?.data?.code], r.text).toEqual([status, c])
const admin = new Client(), oper = new Client(), anon = new Client()
const until = async (fn: () => Promise<boolean>, ms = 30000) => { const t = Date.now(); while (Date.now() - t < ms) { try { if (await fn()) return } catch { /* pas encore */ } await new Promise((r) => setTimeout(r, 300)) } throw new Error('délai dépassé') }
const rows = async (q: string, p: unknown[] = []) => (await db.query(q, p)).rows
const count = async (q: string, p: unknown[] = []) => Number((await rows(q, p))[0].n)

// Jeu de données : deux espaces, trois réseaux (dont un hors périmètre et un conteneur), quatre zones directes + une inverse
const S: Record<string, number> = {}
const mkToken = async (name: string, extra: Record<string, unknown> = {}): Promise<Api> => {
  const r = await admin.post('/api/tokens', { name, integration: 'rackloom', scopes: ['registrations:read', 'registrations:write', 'registrations:release'], spaceIds: [S.lab], zoneIds: [S.zlab, S.zapps], expiresDays: 30, ...extra })
  expect(r.status, r.text).toBe(200)
  return new Api(r.json.token)
}
let T: Api

beforeAll(async () => {
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  const stub = join(TMP, 'valide-toujours'); writeFileSync(stub, '#!/bin/sh\nexit 0\n'); chmodSync(stub, 0o755)
  const tools = STUBBED ? { DDI_NAMED_CHECKZONE: stub, DDI_NAMED_CHECKCONF: stub, DDI_KEA_DHCP4: stub } : {}
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, ...tools, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: join(TMP, 'gen'), DDI_INTEGRATION_RATE: String(RATE) } })
  srv.stdout!.on('data', (d) => { srvLog += d }); srv.stderr!.on('data', (d) => { srvLog += d })
  await until(async () => (await fetch(BASE + '/api/health')).status === 200)
  expect((await anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })).status).toBe(200)
  expect((await admin.login('admin', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'oper', role: 'operator', password: PW })).status).toBe(200)
  expect((await oper.login('oper', PW)).status).toBe(200)

  const id = async (r: Promise<{ status: number; json: any; text: string }>) => { const x = await r; expect(x.status, x.text).toBe(200); return x.json.id as number }
  S.lab = 1   // espace par défaut
  S.hors = await id(admin.post('/api/ipam/spaces', { name: 'hors-perimetre' }))
  S.vlan = await id(admin.post('/api/ipam/vlans', { vlan_id: 30, name: 'srv', hostname_pattern: 'srv##' }))
  S.net = await id(admin.post('/api/ipam/subnets', { cidr: '192.0.2.0/24', name: 'lab', space_id: S.lab, gateway: '192.0.2.1' }))
  S.net2 = await id(admin.post('/api/ipam/subnets', { cidr: '192.0.3.0/24', name: 'srv', space_id: S.lab, vlan_id: S.vlan }))
  S.netHors = await id(admin.post('/api/ipam/subnets', { cidr: '198.51.100.0/24', name: 'hors', space_id: S.hors }))
  S.box = await id(admin.post('/api/ipam/subnets', { cidr: '10.0.0.0/8', name: 'conteneur', space_id: S.lab, kind: 'container' }))
  const zone = (name: string, extra = {}) => id(admin.post('/api/dns/zones', { name, type: 'primary', ...extra }))
  S.zlab = await zone('lab.example.test'); S.zapps = await zone('apps.example.test'); S.zhors = await zone('hors.example.test'); S.zrev = await zone('2.0.192.in-addr.arpa')
  for (const z of [S.zlab, S.zapps, S.zhors, S.zrev]) await admin.post('/api/dns/records', { zone_id: z, name: '@', type: 'NS', rdata: 'ns.elsewhere.example.' })   // named-checkzone refuse une zone primaire sans NS
  S.zsec = await id(admin.post('/api/dns/zones', { name: 'secondaire.example.test', type: 'secondary', masters: ['192.0.2.200'] }))
  T = await mkToken('rackloom-lab')
}, 300000)
afterAll(async () => { srv?.kill('SIGTERM'); srv2?.kill('SIGTERM'); await db?.end(); rmSync(TMP, { recursive: true, force: true }) })

const spec = (o: Record<string, unknown> = {}) => ({ hostname: 'web01', zone: 'lab.example.test', subnet: '192.0.2.0/24', ...o })
const recs = (zoneId: number) => rows("select name, type, rdata, ttl, comment from dns_records where zone_id = $1 and type <> 'NS' order by type, name", [zoneId])

describe('jetons d\'intégration', () => {
  it('création réservée aux administrateurs ; champs d\'intégration refusés sans « integration »', async () => {
    code(await oper.post('/api/tokens', { name: 'x', integration: 'rackloom', scopes: ['registrations:read'], spaceIds: [1], zoneIds: [S.zlab], expiresDays: 30 }), 403, 'forbidden')
    code(await admin.post('/api/tokens', { name: 'x', role: 'viewer', expiresDays: null, scopes: ['registrations:read'] }), 400, 'integration_required')
    code(await admin.post('/api/tokens', { name: 'x', expiresDays: null }), 400, 'validation')
  })
  it('périmètre, expiration (≤ 365 jours) et rôle : tout est exigé, rien n\'est supposé', async () => {
    const ok = { name: 'v', integration: 'rackloom', scopes: ['registrations:read'], spaceIds: [S.lab], zoneIds: [S.zlab], expiresDays: 30 }
    code(await admin.post('/api/tokens', { ...ok, expiresDays: null }), 400, 'integration_expiry_required')
    code(await admin.post('/api/tokens', { ...ok, expiresDays: 366 }), 400, 'integration_expiry_required')
    code(await admin.post('/api/tokens', { ...ok, role: 'operator' }), 400, 'role_not_allowed')
    code(await admin.post('/api/tokens', { ...ok, scopes: undefined }), 400, 'integration_scope_required')
    code(await admin.post('/api/tokens', { ...ok, spaceIds: undefined }), 400, 'integration_scope_required')
    code(await admin.post('/api/tokens', { ...ok, zoneIds: undefined }), 400, 'integration_scope_required')
    code(await admin.post('/api/tokens', { ...ok, spaceIds: [9999] }), 400, 'unknown_space')
    code(await admin.post('/api/tokens', { ...ok, zoneIds: [S.zsec] }), 400, 'unknown_zone')   // une zone secondaire ne reçoit rien
    code(await admin.post('/api/tokens', { ...ok, allowedCidrs: ['pas-un-reseau'] }), 400, 'invalid_cidr')
    expect((await admin.post('/api/tokens', { ...ok, integration: 'Rack Loom' })).status).toBe(400)
    expect((await admin.post('/api/tokens', { ...ok, scopes: ['registrations:delete'] })).status).toBe(400)
  })
  it('le rôle vient des droits ; le secret n\'est rendu qu\'une fois ; seule l\'empreinte est en base ; l\'audit n\'en contient rien', async () => {
    const ro = await admin.post('/api/tokens', { name: 'lecture', integration: 'rackloom', scopes: ['registrations:read'], spaceIds: [S.lab], zoneIds: [S.zlab], expiresDays: 7, allowedCidrs: ['127.0.0.1'] })
    expect(ro.status, ro.text).toBe(200); expect(ro.json.role).toBe('viewer'); expect(ro.json.token).toMatch(/^ddi_/)
    const list = (await admin.get('/api/tokens')).json.items as any[]
    const row = list.find((t) => t.name === 'lecture')
    expect(row).toMatchObject({ integration: 'rackloom', scopes: ['registrations:read'], space_ids: [S.lab], zone_ids: [S.zlab], allowed_cidrs: ['127.0.0.1/32'], role: 'viewer', active: true })
    expect(JSON.stringify(list)).not.toContain(ro.json.token)
    const [db1] = await rows('select token_hash from api_tokens where id = $1', [row.id]); expect(db1.token_hash).toMatch(/^[0-9a-f]{64}$/)
    expect(JSON.stringify(await rows("select detail from audit_log where action = 'token_create'"))).not.toContain(ro.json.token)
    const rw = (await admin.get('/api/tokens')).json.items.find((t: any) => t.name === 'rackloom-lab')
    expect(rw).toMatchObject({ role: 'operator', scopes: ['registrations:read', 'registrations:write', 'registrations:release'] })
  })
  it('un jeton d\'intégration ne sort jamais de l\'API d\'intégration, et un jeton ordinaire n\'y entre pas', async () => {
    for (const p of ['/api/ipam/subnets', '/api/dns/zones', '/api/tokens', '/api/ipam/spaces', '/api/openapi.json']) expect(await T.raw('GET', p), p).toBe(403)
    expect(await T.raw('POST', '/api/ipam/spaces')).toBe(403)
    const cl = await admin.post('/api/tokens', { name: 'ordinaire', role: 'operator', expiresDays: null })
    const classic = new Api(cl.json.token)
    code(await classic.get('/capabilities'), 403, 'integration_token_required')
    code(await classic.put('/registrations/x', spec({ ip: '192.0.2.50', subnet: undefined })), 403, 'integration_token_required')
    expect((await classic.raw('GET', '/api/ipam/subnets'))).toBe(200)   // inchangé : un jeton ordinaire reste ce qu'il était
    code(await admin.get('/api/integration/v1/capabilities'), 403, 'integration_token_required')   // une session, même administrateur, n'est pas un jeton d'intégration
    code(await anon.get('/api/integration/v1/capabilities'), 401, 'unauthenticated')
    expect((await new Api('ddi_' + 'x'.repeat(40)).get('/capabilities')).status).toBe(401)
  })
  it('révoqué ou expiré : refusé aussitôt', async () => {
    const t = await mkToken('ephemere'); expect((await t.get('/capabilities')).status).toBe(200)
    const id = (await rows("select id from api_tokens where name = 'ephemere'"))[0].id
    expect((await admin.del(`/api/tokens/${id}`)).status).toBe(200)
    code(await t.get('/capabilities'), 401, 'invalid_token')
    const e = await mkToken('perime'); await db.query("update api_tokens set expires_at = now() - interval '1 minute' where name = 'perime'")
    code(await e.get('/capabilities'), 401, 'invalid_token')
  })
  it('adresse source : refusée hors liste, jamais trompée par X-Forwarded-For', async () => {
    const ko = await mkToken('src-ko', { allowedCidrs: ['203.0.113.0/24'] })
    code(await ko.get('/capabilities'), 403, 'ip_not_allowed')
    const spoof = new Api(ko.token, { 'x-forwarded-for': '203.0.113.7', 'x-real-ip': '203.0.113.7' })
    code(await spoof.get('/capabilities'), 403, 'ip_not_allowed')
    const good = await mkToken('src-ok', { allowedCidrs: ['203.0.113.0/24', '127.0.0.0/8'] })
    expect((await good.get('/capabilities')).status).toBe(200)
  })
})

describe('capacités et périmètre', () => {
  it('rend la portée du jeton, ni plus ni moins', async () => {
    const r = await T.get('/capabilities')
    expect(r.status, r.text).toBe(200)
    expect(r.json).toMatchObject({ api: 'ipnoria-integration', apiVersion: 1, integration: 'rackloom', cluster: { writable: true },
      features: { release: 'reserved-only', deleteRecords: false, aliases: 'additive', autoApply: false }, limits: { maxAliases: 32, requestsPerMinute: RATE } })
    expect(r.json.scope.zones.map((z: any) => z.name)).toEqual(['apps.example.test', 'lab.example.test'])
    expect(r.json.scope.subnets.map((s: any) => s.cidr).sort()).toEqual(['192.0.2.0/24', '192.0.3.0/24'])   // ni l'espace voisin, ni le conteneur
    expect(r.text).not.toContain('hors.example.test'); expect(r.text).not.toContain('198.51.100')
    expect((await T.get('/zones')).json.items.map((z: any) => z.name)).toEqual(['apps.example.test', 'lab.example.test'])
    expect((await T.get('/subnets')).json.items.map((s: any) => s.cidr)).toEqual(['192.0.2.0/24', '192.0.3.0/24'])
  })
  it('un jeton en lecture ne peut rien écrire', async () => {
    const ro = await mkToken('seule-lecture', { scopes: ['registrations:read'] })
    expect((await ro.put('/registrations/ro1', spec())).status).toBe(403)
    expect((await ro.post('/registrations/ro1/confirm')).status).toBe(403)
    expect((await ro.del('/registrations/ro1')).status).toBe(403)
    expect((await ro.get('/registrations')).status).toBe(200)
  })
  it('« release » est un droit à part', async () => {
    const nr = await mkToken('sans-release', { scopes: ['registrations:read', 'registrations:write'] })
    expect((await nr.put('/registrations/nr1', spec({ hostname: 'nr01' }))).status).toBe(201)
    code(await nr.del('/registrations/nr1'), 403, 'scope_denied')
    expect((await T.del('/registrations/nr1')).status).toBe(200)   // l'autre jeton de la même intégration, lui, peut
  })
})

describe('aperçu', () => {
  it('annonce adresse, enregistrements et refus sans rien écrire', async () => {
    const before = [await count('select count(*)::int n from addresses'), await count('select count(*)::int n from dns_records'), await count('select count(*)::int n from integration_registrations')]
    const r = await T.post('/preview', spec({ hostname: 'prev01', aliases: [{ name: 'www' }, { name: 'api.apps.example.test' }] }))
    expect(r.status, r.text).toBe(200)
    expect(r.json).toMatchObject({ ok: true, written: false, problems: [], plan: { fqdn: 'prev01.lab.example.test', ipSource: 'allocated', subnet: '192.0.2.0/24', zone: 'lab.example.test', ptr: 'will_create' } })
    expect(r.json.plan.ip).toMatch(/^192\.0\.2\.\d+$/); expect(r.json.plan.ip).not.toBe('192.0.2.1')   // la passerelle n'est jamais attribuée
    expect(r.json.plan.aliases.map((a: any) => a.fqdn)).toEqual(['www.lab.example.test', 'api.apps.example.test'])
    expect([await count('select count(*)::int n from addresses'), await count('select count(*)::int n from dns_records'), await count('select count(*)::int n from integration_registrations')]).toEqual(before)
  })
  it('liste tous les refus d\'une demande, avec un code stable', async () => {
    const r = await T.post('/preview', spec({ hostname: 'x', aliases: [{ name: 'a.inconnue.test' }, { name: '*.lab.example.test' }, { name: 'x' }] }))
    expect(r.json.ok).toBe(false)
    expect(r.json.problems.map((p: any) => p.code).sort()).toEqual(['alias_wildcard', 'alias_zone_not_allowed', 'cname_self'])
  })
  it('refuse une demande mal formée ou qui sort du périmètre', async () => {
    expect((await T.post('/preview', { hostname: 'x', zone: 'lab.example.test' })).status).toBe(400)   // ni adresse ni réseau
    expect((await T.post('/preview', spec({ rdata: '1.2.3.4' }))).status).toBe(400)   // aucun champ technique
    const z = await T.post('/preview', spec({ zone: 'hors.example.test' }))   // un aperçu rend ses refus dans le corps, sans rien révéler de la zone voisine
    expect([z.status, z.json.ok, z.json.problems[0].code, z.json.plan]).toEqual([200, false, 'zone_not_allowed', null])
    const n = await T.post('/preview', spec({ subnet: '198.51.100.0/24' }))
    expect([n.json.ok, n.json.problems[0].code]).toEqual([false, 'subnet_not_allowed'])
    const i = await T.post('/preview', spec({ subnet: undefined, ip: '198.51.100.9' }))
    expect([i.json.ok, i.json.problems[0].code]).toEqual([false, 'ip_not_in_scope'])
    const o = await T.post('/preview', spec({ subnet: '192.0.2.0/24', ip: '192.0.3.9' }))
    expect([o.json.ok, o.json.problems[0].code]).toEqual([false, 'ip_not_in_subnet'])
  })
})

describe('enregistrement : réservation, confirmation, rejeu', () => {
  let ip1 = ''
  it('réserver ET confirmer en un appel : A, PTR et CNAME créés ensemble, adresse « utilisée »', async () => {
    const body = spec({ aliases: [{ name: 'www' }, { name: 'api.apps.example.test', ttl: 120 }], ttl: 300, comment: 'déploiement 42', confirm: true })
    const r = await T.put('/registrations/dep42.web01', body)
    expect(r.status, r.text).toBe(201)
    ip1 = r.json.host.ip
    expect(r.json).toMatchObject({ ref: 'dep42.web01', state: 'confirmed', replayed: false, ptr: 'created',
      host: { fqdn: 'web01.lab.example.test', zone: 'lab.example.test', subnet: '192.0.2.0/24' }, dns: { state: 'pending_deploy' } })
    expect(ip1).toMatch(/^192\.0\.2\.\d+$/); expect(ip1).not.toBe('192.0.2.1')
    expect(r.json.records.map((x: any) => [x.type, x.fqdn, x.value])).toEqual([
      ['A', 'web01.lab.example.test', ip1], ['PTR', `${ip1.split('.')[3]}.2.0.192.in-addr.arpa`, 'web01.lab.example.test'],
      ['CNAME', 'api.apps.example.test', 'web01.lab.example.test'], ['CNAME', 'www.lab.example.test', 'web01.lab.example.test'],
    ])
    expect(r.json.aliases).toEqual([{ fqdn: 'www.lab.example.test', ttl: 300, state: 'created' }, { fqdn: 'api.apps.example.test', ttl: 120, state: 'created' }])
    // la base : tout est là, marqué, et les zones sont « à déployer »
    expect((await recs(S.zlab)).map((x) => [x.type, x.name, x.ttl])).toEqual(expect.arrayContaining([['A', 'web01', 300], ['CNAME', 'www', 300]]))
    expect((await recs(S.zapps)).map((x) => [x.type, x.name, x.ttl, x.rdata])).toEqual([['CNAME', 'api', 120, 'web01.lab.example.test.']])
    expect((await recs(S.zrev)).map((x) => [x.type, x.rdata])).toEqual([['PTR', 'web01.lab.example.test.']])
    expect((await recs(S.zlab)).find((x) => x.type === 'A')!.comment).toContain('rackloom')
    expect(await rows('select status, source, external_id, owner, hostname from addresses where host(ip) = $1', [ip1])).toEqual([{ status: 'used', source: 'integration', external_id: 'dep42.web01', owner: 'integration:rackloom', hostname: 'web01' }])
    expect((await rows('select dirty from dns_zones where id = any($1)', [[S.zlab, S.zapps, S.zrev]])).map((z) => z.dirty)).toEqual([true, true, true])
  })
  it('même demande rejouée : même résultat, rien de plus (idempotence)', async () => {
    const before = [await count('select count(*)::int n from dns_records'), await count('select count(*)::int n from addresses')]
    const r = await T.put('/registrations/dep42.web01', spec({ aliases: [{ name: 'api.apps.example.test', ttl: 120 }, { name: 'WWW' }], ttl: 300, comment: 'déploiement 42', confirm: true }))
    expect([r.status, r.json.replayed, r.json.state, r.json.host.ip]).toEqual([200, true, 'confirmed', ip1])   // ordre et casse des alias sans effet
    expect([await count('select count(*)::int n from dns_records'), await count('select count(*)::int n from addresses')]).toEqual(before)
    expect((await T.get('/registrations/dep42.web01')).json).toMatchObject({ state: 'confirmed', host: { ip: ip1 } })
  })
  it('autre demande sous la même référence : refusée, rien ne change', async () => {
    code(await T.put('/registrations/dep42.web01', spec({ hostname: 'web99', confirm: true })), 409, 'ref_conflict')
    code(await T.put('/registrations/dep42.web01', spec({ aliases: [{ name: 'autre' }], confirm: true, ttl: 300, comment: 'déploiement 42' })), 409, 'ref_conflict')
  })
  it('réserver seul : adresse « réservée », aucun enregistrement DNS ; confirmer ensuite, puis rejouer', async () => {
    const r = await T.put('/registrations/dep43.db01', spec({ hostname: 'db01', aliases: [{ name: 'sql' }] }))
    expect(r.status, r.text).toBe(201)
    expect(r.json).toMatchObject({ state: 'reserved', records: [], ptr: null, dns: { state: 'not_published' }, aliases: [{ fqdn: 'sql.lab.example.test', state: 'planned' }] })
    expect(await rows('select status from addresses where host(ip) = $1', [r.json.host.ip])).toEqual([{ status: 'reserved' }])
    expect((await recs(S.zlab)).some((x) => x.name === 'db01' || x.name === 'sql')).toBe(false)
    const c = await T.post('/registrations/dep43.db01/confirm')
    expect(c.status, c.text).toBe(200)
    expect(c.json).toMatchObject({ state: 'confirmed', replayed: false, ptr: 'created', dns: { state: 'pending_deploy' } })
    expect(c.json.host.ip).toBe(r.json.host.ip)   // l'adresse annoncée à la réservation est celle qui est confirmée
    expect(await rows('select status from addresses where host(ip) = $1', [r.json.host.ip])).toEqual([{ status: 'used' }])
    expect((await T.post('/registrations/dep43.db01/confirm')).json.replayed).toBe(true)
    code(await T.post('/registrations/inconnue/confirm'), 404, 'not_found')
    code(await T.get('/registrations/inconnue'), 404, 'not_found')
  })
  it('adresse donnée plutôt qu\'attribuée', async () => {
    const r = await T.put('/registrations/dep44.app01', spec({ hostname: 'app01', subnet: undefined, ip: '192.0.2.77', confirm: true }))
    expect(r.status, r.text).toBe(201); expect(r.json.host).toMatchObject({ ip: '192.0.2.77', subnet: '192.0.2.0/24' })
    expect((await recs(S.zrev)).map((x) => x.rdata)).toContain('app01.lab.example.test.')
    code(await T.put('/registrations/dep44.bis', spec({ hostname: 'bis01', subnet: undefined, ip: '192.0.2.77' })), 409, 'ip_in_use')
    code(await T.put('/registrations/dep44.gw', spec({ hostname: 'gw01', subnet: undefined, ip: '192.0.2.1' })), 409, 'ip_in_use')   // la passerelle est déjà une adresse
  })
  it('liste et lecture, filtrées par intégration et par état', async () => {
    const all = (await T.get('/registrations')).json.items as any[]
    expect(all.map((x) => x.ref)).toEqual(expect.arrayContaining(['dep42.web01', 'dep43.db01', 'dep44.app01']))
    expect((await T.get('/registrations?state=reserved')).json.items.every((x: any) => x.state === 'reserved')).toBe(true)
    expect((await T.get('/registrations?state=nimporte')).status).toBe(400)
    // une autre intégration ne voit pas les références de celle-ci
    const other = await admin.post('/api/tokens', { name: 'autre-outil', integration: 'autre', scopes: ['registrations:read'], spaceIds: [S.lab], zoneIds: [S.zlab], expiresDays: 30 })
    const o = new Api(other.json.token)
    expect((await o.get('/registrations')).json.items).toEqual([])
    code(await o.get('/registrations/dep42.web01'), 404, 'not_found')
  })
})

describe('conflits : tout ou rien', () => {
  const snap = async () => [await count('select count(*)::int n from dns_records'), await count('select count(*)::int n from addresses'), await count('select count(*)::int n from integration_registrations')]
  it('nom déjà pris, alias déjà occupé, zone ou réseau hors périmètre : refus nets, sans trace', async () => {
    const before = await snap()
    code(await T.put('/registrations/c1', spec({ hostname: 'web01' })), 409, 'name_taken')
    code(await T.put('/registrations/c2', spec({ hostname: 'neuf01', aliases: [{ name: 'www' }] })), 409, 'cname_conflict')
    code(await T.put('/registrations/c3', spec({ hostname: 'neuf02', aliases: [{ name: 'web01' }] })), 409, 'cname_conflict')   // le nom d'un hôte existant n'est pas un alias
    code(await T.put('/registrations/c4', spec({ hostname: 'neuf03', zone: 'hors.example.test' })), 403, 'zone_not_allowed')
    code(await T.put('/registrations/c5', spec({ hostname: 'neuf04', subnet: '198.51.100.0/24' })), 403, 'subnet_not_allowed')
    code(await T.put('/registrations/c6', spec({ hostname: 'neuf05', subnet: undefined, ip: '198.51.100.9' })), 403, 'ip_not_in_scope')
    code(await T.put('/registrations/c7', spec({ hostname: 'neuf06', aliases: [{ name: 'x.hors.example.test' }] })), 403, 'alias_zone_not_allowed')
    code(await T.put('/registrations/c8', spec({ hostname: 'neuf07', aliases: [{ name: 'lab.example.test' }] })), 400, 'cname_apex')
    code(await T.put('/registrations/c9', spec({ hostname: 'neuf08', aliases: [{ name: '*.lab.example.test' }] })), 400, 'alias_wildcard')
    code(await T.put('/registrations/c10', spec({ hostname: 'neuf09', aliases: [{ name: 'a' }, { name: 'a.lab.example.test' }] })), 400, 'alias_duplicate')
    code(await T.put('/registrations/c11', spec({ hostname: 'neuf10', subnet: '10.0.0.0/8' })), 400, 'container_no_addresses')   // un conteneur ne porte pas d'adresses
    expect(await snap()).toEqual(before)
  })
  it('règle de nommage du réseau (motif du VLAN) appliquée', async () => {
    const bad = await T.put('/registrations/n1', spec({ hostname: 'web77', subnet: '192.0.3.0/24' }))
    expect([bad.status, bad.json.data.code, bad.json.data.problems[0].pattern]).toEqual([400, 'hostname_rule', 'srv##'])
    expect((await T.put('/registrations/n2', spec({ hostname: 'srv07', subnet: '192.0.3.0/24' }))).status).toBe(201)
  })
  it('confirmer avec un conflit apparu entre-temps : rien n\'est créé, la réservation reste confirmable', async () => {
    const r = await T.put('/registrations/late1', spec({ hostname: 'late01', aliases: [{ name: 'tard' }] }))
    expect(r.status).toBe(201)
    await db.query("insert into dns_records (zone_id, name, type, rdata) values ($1, 'tard', 'A', '192.0.2.222')", [S.zlab])   // quelqu'un d'autre a pris le nom
    const before = await snap()
    code(await T.post('/registrations/late1/confirm'), 409, 'cname_conflict')
    expect(await snap()).toEqual(before)
    expect((await recs(S.zlab)).some((x) => x.name === 'late01')).toBe(false)
    expect(await rows('select status from addresses where host(ip) = $1', [r.json.host.ip])).toEqual([{ status: 'reserved' }])
    await db.query("delete from dns_records where zone_id = $1 and name = 'tard'", [S.zlab])
    expect((await T.post('/registrations/late1/confirm')).json.state).toBe('confirmed')
  })
  it('PUT avec confirmation qui échoue : aucune adresse ne reste réservée', async () => {
    await db.query("insert into dns_records (zone_id, name, type, rdata) values ($1, 'occupe', 'A', '192.0.2.223')", [S.zlab])
    const before = await snap()
    code(await T.put('/registrations/atom1', spec({ hostname: 'atom01', aliases: [{ name: 'occupe' }], confirm: true })), 409, 'cname_conflict')
    expect(await snap()).toEqual(before)
    expect((await T.get('/registrations/atom1')).status).toBe(404)
  })
  it('PTR existant vers un autre nom : refusé', async () => {
    await db.query("insert into dns_records (zone_id, name, type, rdata) values ($1, '210', 'PTR', 'ancien.example.test.')", [S.zrev])
    code(await T.put('/registrations/ptr1', spec({ hostname: 'ptr01', subnet: undefined, ip: '192.0.2.210' })), 409, 'ptr_taken')
  })
})

describe('simultanéité', () => {
  it('huit demandes en parallèle dans le même réseau : huit adresses différentes', async () => {
    const rs = await Promise.all(Array.from({ length: 8 }, (_, i) => T.put(`/registrations/par${i}`, spec({ hostname: `srv${50 + i}`, subnet: '192.0.3.0/24' }))))
    for (const r of rs) expect(r.status, r.text).toBe(201)
    const ips = rs.map((r) => r.json.host.ip)
    expect(new Set(ips).size).toBe(8)
  })
  it('cinq fois la même référence en même temps : une seule création, quatre rejeux', async () => {
    const body = spec({ hostname: 'twin01', aliases: [{ name: 'jumeau' }], confirm: true })
    const rs = await Promise.all(Array.from({ length: 5 }, () => T.put('/registrations/twin', body).catch(() => null)))
    const ok = rs.filter((r) => r && (r.status === 201 || r.status === 200))
    expect(ok.length, JSON.stringify(rs.map((r) => r?.status))).toBe(5)
    expect(ok.filter((r) => r!.status === 201)).toHaveLength(1)
    expect(new Set(ok.map((r) => r!.json.host.ip)).size).toBe(1)
    expect(await count("select count(*)::int n from dns_records where name in ('twin01','jumeau')")).toBe(2)
    expect(await count("select count(*)::int n from integration_registrations where external_ref = 'twin'")).toBe(1)
  })
})

describe('alias ajoutés après coup', () => {
  it('s\'ajoutent, sans jamais se retirer ; un rejeu ne crée rien', async () => {
    const r = await T.post('/registrations/dep42.web01/aliases', { aliases: [{ name: 'db' }, { name: 'cache.apps.example.test', ttl: 60 }] })
    expect(r.status, r.text).toBe(200)
    expect(r.json).toMatchObject({ added: 2, replayed: false })
    expect(r.json.aliases.map((a: any) => [a.fqdn, a.state])).toEqual([['www.lab.example.test', 'created'], ['api.apps.example.test', 'created'], ['db.lab.example.test', 'created'], ['cache.apps.example.test', 'created']])
    const again = await T.post('/registrations/dep42.web01/aliases', { aliases: [{ name: 'db' }, { name: 'www' }] })
    expect([again.status, again.json.added, again.json.replayed]).toEqual([200, 0, true])
    expect(await count("select count(*)::int n from dns_records where type = 'CNAME' and rdata = 'web01.lab.example.test.'")).toBe(4)
  })
  it('un alias en conflit refuse toute la demande', async () => {
    const before = await count('select count(*)::int n from dns_records')
    code(await T.post('/registrations/dep42.web01/aliases', { aliases: [{ name: 'ok1' }, { name: 'web01' }] }), 400, 'cname_self')
    code(await T.post('/registrations/dep42.web01/aliases', { aliases: [{ name: 'ok2' }, { name: 'app01' }] }), 409, 'cname_conflict')
    code(await T.post('/registrations/dep42.web01/aliases', { aliases: [{ name: 'x.hors.example.test' }] }), 403, 'alias_zone_not_allowed')
    expect((await T.post('/registrations/dep42.web01/aliases', { aliases: [] })).status).toBe(400)
    expect(await count('select count(*)::int n from dns_records')).toBe(before)
    code(await T.post('/registrations/inconnue/aliases', { aliases: [{ name: 'z' }] }), 404, 'not_found')
  })
  it('sur une réservation non confirmée : planifiés, créés à la confirmation', async () => {
    const r = await T.put('/registrations/plan1', spec({ hostname: 'plan01' }))
    const a = await T.post('/registrations/plan1/aliases', { aliases: [{ name: 'prevu' }] })
    expect(a.json.aliases).toEqual([{ fqdn: 'prevu.lab.example.test', ttl: null, state: 'planned' }])
    expect((await recs(S.zlab)).some((x) => x.name === 'prevu')).toBe(false)
    const c = await T.post('/registrations/plan1/confirm')
    expect(c.json.aliases).toEqual([{ fqdn: 'prevu.lab.example.test', ttl: null, state: 'created' }]); expect(c.json.host.ip).toBe(r.json.host.ip)
  })
  it('limite : 32 alias au plus par hôte', async () => {
    await T.put('/registrations/lim1', spec({ hostname: 'lim01' }))
    const batch = (from: number, n: number) => ({ aliases: Array.from({ length: n }, (_, i) => ({ name: `l${from + i}` })) })
    expect((await T.post('/registrations/lim1/aliases', batch(0, 30))).status).toBe(200)
    code(await T.post('/registrations/lim1/aliases', batch(100, 3)), 400, 'too_many_aliases')
    expect((await T.post('/registrations/lim1/aliases', batch(200, 33))).status).toBe(400)
  })
})

describe('libération', () => {
  it('libère une réservation non confirmée : l\'adresse redevient disponible, la référence est close', async () => {
    const r = await T.put('/registrations/rel1', spec({ hostname: 'rel01', subnet: undefined, ip: '192.0.2.150' }))
    expect(r.status).toBe(201)
    const d = await T.del('/registrations/rel1')
    expect(d.status, d.text).toBe(200); expect(d.json).toMatchObject({ state: 'released', replayed: false })
    expect(await count("select count(*)::int n from addresses where host(ip) = '192.0.2.150'")).toBe(0)
    expect((await T.del('/registrations/rel1')).json).toMatchObject({ state: 'released', replayed: true })
    code(await T.put('/registrations/rel1', spec({ hostname: 'rel01', subnet: undefined, ip: '192.0.2.150' })), 409, 'ref_released')
    code(await T.post('/registrations/rel1/confirm'), 409, 'ref_released')
    code(await T.post('/registrations/rel1/aliases', { aliases: [{ name: 'z' }] }), 409, 'ref_released')
    expect((await T.put('/registrations/rel2', spec({ hostname: 'rel02', subnet: undefined, ip: '192.0.2.150' }))).status).toBe(201)   // l'adresse peut servir à une autre référence
  })
  it('une confirmation ne se défait pas par cette API : aucun enregistrement n\'est supprimé', async () => {
    const before = await count('select count(*)::int n from dns_records')
    code(await T.del('/registrations/dep42.web01'), 409, 'registration_confirmed')
    expect(await count('select count(*)::int n from dns_records')).toBe(before)
    code(await T.del('/registrations/inconnue'), 404, 'not_found')
  })
})

describe(`publication DNS et déploiement${STUBBED ? ' (validateurs BIND/Kea simulés : outils absents de cette machine)' : ''}`, () => {
  it('« confirmé » n\'est pas « résolu » : l\'état suit le déploiement de la zone', async () => {
    expect((await T.get('/registrations/dep42.web01')).json.dns).toMatchObject({ state: 'pending_deploy' })
    expect((await T.get('/zones')).json.items.find((z: any) => z.name === 'lab.example.test').pending_deploy).toBe(true)
    const d = await admin.post('/api/system/apply', { deploy: true })
    expect(d.json, d.text).toMatchObject({ ok: true, deployed: true })
    expect((await T.get('/registrations/dep42.web01')).json.dns).toMatchObject({ state: 'published', zones: ['apps.example.test', 'lab.example.test', '2.0.192.in-addr.arpa'].sort() })
    expect((await T.get('/zones')).json.items.every((z: any) => z.pending_deploy === false)).toBe(true)
  })
  it('déploiement automatique : réglage réservé aux administrateurs, désactivé par défaut, audité', async () => {
    code(await oper.get('/api/integration/settings'), 403, 'forbidden')
    code(await oper.put('/api/integration/settings', { autoApply: true }), 403, 'forbidden')
    expect((await admin.get('/api/integration/settings')).json).toEqual({ autoApply: false })
    expect((await admin.put('/api/integration/settings', { autoApply: 'oui' })).status).toBe(400)
    expect((await T.post('/registrations/dep42.web01/aliases', { aliases: [{ name: 'manuel' }] })).json.apply).toBeUndefined()   // sans réglage, aucun déploiement
    expect((await admin.put('/api/integration/settings', { autoApply: true })).json).toEqual({ autoApply: true })
    expect((await T.get('/capabilities')).json.features.autoApply).toBe(true)
    const r = await T.put('/registrations/auto1', spec({ hostname: 'auto01', aliases: [{ name: 'direct' }], confirm: true }))
    expect(r.status, r.text).toBe(201)
    expect(r.json.apply).toEqual({ attempted: true, deployed: true }); expect(r.json.dns.state).toBe('published')
    expect(await count("select count(*)::int n from audit_log where action = 'config_deploy' and detail->>'integration' = 'rackloom'")).toBe(1)
    // une réservation simple ne déploie rien
    expect((await T.put('/registrations/auto2', spec({ hostname: 'auto02' }))).json.apply).toBeUndefined()
    expect((await admin.put('/api/integration/settings', { autoApply: false })).status).toBe(200)
  })
})

describe('audit, débit, documentation', () => {
  it('chaque écriture est auditée, sous le nom du jeton, sans aucun secret', async () => {
    const a = await rows("select action, username, detail::text as detail from audit_log where action like 'integration.%' order by id")
    expect(new Set(a.map((x) => x.action))).toEqual(new Set(['integration.reserve', 'integration.confirm', 'integration.aliases', 'integration.release', 'integration.settings']))
    expect(a.find((x) => x.action === 'integration.reserve' && x.detail.includes('dep42.web01'))!.username).toBe('token:rackloom-lab')
    const tokens = (await rows("select token_hash from api_tokens")).map((x) => x.token_hash)
    for (const t of [T.token, ...tokens]) expect(JSON.stringify(a)).not.toContain(t)
    expect(srvLog).not.toContain(T.token)
  })
  it('débit limité par jeton : 429 avec Retry-After, un autre jeton n\'est pas touché', async () => {
    // second nœud sur la même base, débit minimal : le compteur est propre à chaque nœud, le jeton est commun
    srv2 = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT2), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
      DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: join(TMP, 'gen2'), DDI_INTEGRATION_RATE: String(LOW_RATE) } })
    srv2.stdout!.on('data', (d) => { srvLog += d }); srv2.stderr!.on('data', (d) => { srvLog += d })
    await until(async () => (await fetch(`http://127.0.0.1:${PORT2}/api/health`)).status === 200)
    const t = await mkToken('rafale'); const other = await mkToken('calme')
    const hit = (tok: string) => fetch(`http://127.0.0.1:${PORT2}/api/integration/v1/capabilities`, { headers: { authorization: `Bearer ${tok}` } })
    const rs: number[] = []
    for (let i = 0; i < LOW_RATE + 3; i++) rs.push((await hit(t.token)).status)
    expect(rs.slice(0, LOW_RATE).every((s) => s === 200), JSON.stringify(rs)).toBe(true)
    expect(rs.slice(LOW_RATE)).toEqual([429, 429, 429])
    const r = await hit(t.token)
    expect((await r.json()).data.code).toBe('rate_limited'); expect(Number(r.headers.get('retry-after'))).toBeGreaterThan(0)
    expect((await hit(other.token)).status).toBe(200)
  })
  it('OpenAPI : décrit les routes et les schémas d\'entrée, sans secret ni valeur propre à l\'installation', async () => {
    const d = (await T.get('/openapi.json')).json
    expect(d.openapi).toBe('3.0.3')
    expect(Object.keys(d.paths)).toEqual(expect.arrayContaining(['/integration/v1/registrations/{ref}', '/integration/v1/registrations/{ref}/confirm', '/integration/v1/registrations/{ref}/aliases', '/integration/v1/preview']))
    expect(Object.keys(d.components.schemas.RegistrationSpec.properties).sort()).toEqual(['aliases', 'comment', 'confirm', 'hostname', 'ip', 'subnet', 'ttl', 'zone'])
    expect(d.components.schemas.RegistrationSpec.additionalProperties).toBe(false)
    code(await new Api((await admin.post('/api/tokens', { name: 'doc-ordinaire', role: 'viewer', expiresDays: null })).json.token).get('/openapi.json'), 403, 'integration_token_required')
  })
})
