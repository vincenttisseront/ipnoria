// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, outils BIND et Kea réels) : 0.28.0 — application en direct des modifications simples.
// Root est une doublure : elle lit le marqueur et rend un résultat, accepté ou refusé. L'effet sur de vrais services est dans tests/b53-live-apply-live.sh et b54.
import { spawn, type ChildProcess } from 'node:child_process'
import http from 'node:http'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const PORT = 3500, BASE = `http://127.0.0.1:${PORT}`, DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const TMP = mkdtempSync(join(tmpdir(), 'ddi-s70-')), GEN = join(TMP, 'gen'), STATUS = join(TMP, 'reload-status'); mkdirSync(GEN)
let srv: ChildProcess, db: pg.Client, srvLog = '', root: ReturnType<typeof setInterval>
const fake = { ok: true, message: 'configuration appliquée', on: true, seen: '', runs: 0 }

class Client {
  cookie = ''; csrf = ''
  async req(method: string, path: string, body?: unknown, extra: Record<string, string> = {}) {
    const headers: Record<string, string> = { cookie: this.cookie, ...extra }
    if (body !== undefined) headers['content-type'] = 'application/json'
    if (method !== 'GET' && this.csrf) headers['x-csrf-token'] = this.csrf
    const r = await fetch(BASE + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' })
    for (const c of r.headers.getSetCookie?.() ?? []) { const kv = c.split(';')[0]!; if (kv.startsWith('ddi_session=')) this.cookie = kv }
    const text = await r.text(); let json: any = null; try { json = JSON.parse(text) } catch { /* HTML */ }
    return { status: r.status, json, text }
  }
  get = (p: string) => this.req('GET', p); post = (p: string, b: unknown = {}) => this.req('POST', p, b); put = (p: string, b: unknown) => this.req('PUT', p, b); del = (p: string) => this.req('DELETE', p)
  async login(u: string, p: string) { const r = await this.post('/api/auth/login', { username: u, password: p }); if (r.status === 200) this.csrf = r.json.csrf; return r }
}
const code = (r: { status: number; json: any }, status: number, c: string) => expect([r.status, r.json?.data?.code]).toEqual([status, c])
const admin = new Client(), oper = new Client(), viewer = new Client(), anon = new Client()
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const until = async (fn: () => Promise<boolean>, ms = 30000) => { const t = Date.now(); while (Date.now() - t < ms) { try { if (await fn()) return } catch { /* pas encore */ } await sleep(100) } throw new Error('délai dépassé') }
const file = (p: string) => readFileSync(join(GEN, p), 'utf8')
const rows = async (sql: string, p: unknown[] = []) => (await db.query(sql, p)).rows
/** Suit une application jusqu'à son résultat. */
async function done(r: { status: number; text: string; json: any }) {
  expect(r.status, r.text).toBe(200); expect(r.json.live?.ticket, r.text).toBeTypeOf('number')
  let v: any
  await until(async () => { v = (await admin.get(`/api/system/live/${r.json.live.ticket}`)).json; return !['queued', 'applying'].includes(v.state) })
  return v
}
const deploy = async () => { const r = (await admin.post('/api/system/apply', { deploy: true })).json; expect(r, JSON.stringify(r)).toMatchObject({ ok: true, deployed: true }); await until(async () => existsSync(STATUS) && readFileSync(STATUS, 'utf8').includes(`marker=${file('.deployed').trim()}`)) }
const pending = async () => (await admin.get('/api/system/config-generation')).json.pending
const kea = () => JSON.parse(file('kea-dhcp4.conf')).Dhcp4.subnet4
let zone = 0, rev = 0, sub = 0, scope = 0

beforeAll(async () => {
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: GEN, DDI_RELOAD_STATUS: STATUS, DDI_LIVE_WAIT_MS: '2500', DDI_ALLOW_PRIVATE_FETCH: '1', DDI_FILTER_UPDATE_MS: '0', DDI_QUERY_LOG: join(TMP, 'aucun.log') } })
  srv.stdout!.on('data', (d) => { srvLog += d }); srv.stderr!.on('data', (d) => { srvLog += d })
  await until(async () => (await fetch(BASE + '/api/health')).status === 200)
  expect((await anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })).status, srvLog.slice(-1500)).toBe(200)
  expect((await admin.login('admin', PW)).status).toBe(200)
  await admin.post('/api/users', { username: 'oper', role: 'operator', password: PW }); await admin.post('/api/users', { username: 'lect', role: 'viewer', password: PW })
  expect((await oper.login('oper', PW)).status).toBe(200); expect((await viewer.login('lect', PW)).status).toBe(200)
  root = setInterval(() => {   // ddibuntu-reload, en deux lignes
    if (!fake.on || !existsSync(join(GEN, '.deployed'))) return
    const m = file('.deployed').trim(); if (!m || m === fake.seen) return
    fake.seen = m; fake.runs++; writeFileSync(`${STATUS}.new`, `at=${Math.floor(Date.now() / 1000)}\nok=${fake.ok ? 1 : 0}\nmarker=${m}\nmessage=${fake.message}\n`); renameSync(`${STATUS}.new`, STATUS)   // d'un bloc, comme le vrai
  }, 80)
  zone = (await admin.post('/api/dns/zones', { name: 'lab.test', type: 'primary' })).json.id; rev = (await admin.post('/api/dns/zones', { name: '0.30.10.in-addr.arpa', type: 'primary' })).json.id
  for (const z of [zone, rev]) await admin.post('/api/dns/records', { zone_id: z, name: '@', type: 'NS', rdata: 'ns1.lab.test.' })
  await admin.post('/api/dns/records', { zone_id: zone, name: 'ns1', type: 'A', rdata: '10.30.0.2' })
  sub = (await admin.post('/api/ipam/subnets', { cidr: '10.30.0.0/24', name: 'Lab' })).json.id
  scope = (await admin.post('/api/dhcp/scopes', { subnet_id: sub, lease_time: 3600, enabled: true, options: {} })).json.id
  await admin.post(`/api/dhcp/scopes/${scope}/pools`, { start: '10.30.0.100', end: '10.30.0.200' })
}, 120000)
afterAll(async () => { clearInterval(root); srv?.kill('SIGTERM'); await db?.end(); rmSync(TMP, { recursive: true, force: true }) })

describe('réglage', () => {
  it('par défaut : pour les administrateurs et les opérateurs ; seul un administrateur le change ; valeurs fermées', async () => {
    expect((await viewer.get('/api/system/live')).json).toEqual({ filter: 'operator', addresses: 'operator' })
    code(await oper.put('/api/system/live', { filter: 'all', addresses: 'all' }), 403, 'forbidden')
    code(await admin.put('/api/system/live', { filter: 'toujours', addresses: 'all' }), 400, 'validation')
    code(await admin.get('/api/system/live/abc'), 400, 'invalid_id'); expect((await admin.get('/api/system/live/12')).json).toEqual({ ticket: 12, state: 'unknown', parts: [], follows: false })
    expect((await anon.get('/api/system/live')).status).toBe(401)
  })
  it('jamais déployé : la modification est enregistrée et le dit ; rien n\'est écrit', async () => {
    const r = await admin.post('/api/filter/rules', { domain: 'avant.example.com', action: 'block' })
    expect(r.json.live).toEqual({ state: 'pending', reason: 'never_deployed' }); expect(existsSync(join(GEN, '.deployed'))).toBe(false)
  })
})

describe('filtrage', () => {
  it('blocage coupé : la règle attend, sans déploiement', async () => {
    await deploy(); const m = file('.deployed')
    const v = await done(await admin.post('/api/filter/rules', { domain: 'coupe.example.com', action: 'block' }))
    expect(v).toMatchObject({ state: 'pending', parts: [{ part: 'filter', state: 'pending', reason: 'blocking_off' }] }); expect(file('.deployed')).toBe(m)
  })
  it('une règle est en service sans déploiement ; seule la zone de filtrage est réécrite', async () => {
    expect((await admin.put('/api/filter/settings', { rpzEnabled: true, rpzAction: 'nxdomain', sinkhole4: '0.0.0.0', sinkhole6: '::' })).json).toEqual({ ok: true })   // activer le blocage n'est pas une modification simple
    await deploy()
    const before = { n: (await rows('select count(*)::int n from deployments'))[0].n, zone: statSync(join(GEN, 'zones/db.lab.test')).mtimeMs, kea: statSync(join(GEN, 'kea-dhcp4.conf')).mtimeMs, serial: Number(/\( (\d+)/.exec(file('zones/db.rpzr'))![1]) }
    const v = await done(await admin.post('/api/filter/rules', { domain: 'pub.example.com', action: 'block' }))
    expect(v).toMatchObject({ state: 'applied', parts: [{ part: 'filter', target: 'filter', state: 'applied' }], follows: false })
    expect(file('zones/db.rpzr')).toContain('\npub.example.com IN CNAME .\n'); expect(Number(/\( (\d+)/.exec(file('zones/db.rpzr'))![1])).toBeGreaterThan(before.serial)
    expect(statSync(join(GEN, 'zones/db.lab.test')).mtimeMs).toBe(before.zone); expect(statSync(join(GEN, 'kea-dhcp4.conf')).mtimeMs).toBe(before.kea)
    expect((await rows('select count(*)::int n from deployments'))[0].n).toBe(before.n)   // pas de « déploiement » de plus dans l'historique
    expect(await pending()).toBe(false); expect((await admin.get('/api/cockpit/summary')).json.pending).toBe(0)
    const a = (await rows("select username, detail from audit_log where action = 'config_live' order by id desc limit 1"))[0]
    expect(a).toMatchObject({ username: 'admin', detail: { confirmed: true, parts: [{ part: 'filter', state: 'applied' }] } })
  })
  it('autoriser, retirer, ajouter en masse, liste, action : même chemin ; déjà couvert : rien à publier', async () => {
    expect((await done(await admin.post('/api/cockpit/action', { domain: 'pub.example.com', action: 'allow' }))).state).toBe('applied'); expect(file('zones/db.rpzr')).toContain('pub.example.com IN CNAME rpz-passthru.')
    expect((await done(await admin.post('/api/filter/rules/bulk', { domains: ['a.example.org', 'b.example.org'], action: 'block' }))).state).toBe('applied'); expect(file('zones/db.rpzr')).toContain('\nb.example.org IN CNAME .\n')
    const l = (await admin.post('/api/filter/lists', { name: 'Liste', category: 'ads', format: 'domains', enabled: true })).json.id
    expect((await done(await admin.post(`/api/filter/lists/${l}/import`, { content: 'liste.example.net\n' }))).state).toBe('applied'); expect(file('zones/db.rpz')).toContain('liste.example.net')
    expect((await done(await admin.put('/api/filter/settings', { rpzEnabled: true, rpzAction: 'nodata', sinkhole4: '0.0.0.0', sinkhole6: '::' }))).state).toBe('applied'); expect(file('zones/db.rpz')).toContain('\nliste.example.net IN CNAME *.\n')
    expect((await done(await admin.del(`/api/filter/lists/${l}`))).state).toBe('applied'); expect(file('zones/db.rpz')).not.toContain('liste.example.net')
    expect((await done(await admin.post('/api/filter/rules/bulk', { domains: ['a.example.org'], action: 'block' }))).state).toBe('none')
  })
  it('dix règles d\'un coup : regroupées, toutes en service', async () => {
    const n = fake.runs, rs = await Promise.all(Array.from({ length: 10 }, (_, i) => admin.post('/api/filter/rules', { domain: `rafale${i}.example.com`, action: 'block' })))
    for (const r of rs) expect((await done(r)).state).toBe('applied')
    for (let i = 0; i < 10; i++) expect(file('zones/db.rpzr')).toContain(`rafale${i}.example.com IN CNAME`)
    expect(fake.runs - n).toBeLessThanOrEqual(3)
  })
  it('précédence entre règles et listes : le plus spécifique l\'emporte toujours, comme l\'annonce « Tester »', async () => {
    const l = (await admin.post('/api/filter/lists', { name: 'Prec', category: 'ads', format: 'domains', enabled: true })).json.id
    await done(await admin.post(`/api/filter/lists/${l}/import`, { content: 'ads.grand.example\nsous.ok.mechant.example\nmechant.example\n' }))
    await done(await admin.post('/api/filter/rules', { domain: 'grand.example', action: 'allow' })); expect((await done(await admin.post('/api/filter/rules', { domain: 'ok.mechant.example', action: 'allow' }))).state).toBe('applied')
    const r = file('zones/db.rpzr'), chk = async (d: string) => (await admin.get(`/api/filter/check?domain=${d}`)).json.blocked
    // l'entrée de liste plus précise qu'une autorisation est reprise dans la zone des règles, qui est lue la première ; les autres non
    expect(r).toContain('\ngrand.example IN CNAME rpz-passthru.\n'); expect(r).toContain('\nads.grand.example IN CNAME '); expect(r).not.toMatch(/\nmechant\.example IN/); expect(r).toContain('\nok.mechant.example IN CNAME rpz-passthru.\n')
    expect([await chk('ads.grand.example'), await chk('www.grand.example'), await chk('x.ok.mechant.example'), await chk('mechant.example')]).toEqual([true, false, false, true])
    await done(await admin.del(`/api/filter/lists/${l}`)); expect(file('zones/db.rpzr')).not.toContain('ads.grand.example')
  })
  it('une règle ne réécrit que la zone des règles, pas celle des listes', async () => {
    const m = statSync(join(GEN, 'zones/db.rpz')).mtimeMs; expect((await done(await admin.post('/api/filter/rules', { domain: 'petite.example.com', action: 'block' }))).state).toBe('applied'); expect(statSync(join(GEN, 'zones/db.rpz')).mtimeMs).toBe(m)
  })
  it('filtrage déployé par une version antérieure (une seule zone) : la règle attend un déploiement, et le dit', async () => {
    const f = (await rows('select id, files from deployments where ok order by id desc limit 1'))[0], { 'zones/db.rpzr': _r, ...old } = f.files; void _r
    await db.query('update deployments set files = $2::jsonb where id = $1', [f.id, JSON.stringify(old)])
    expect(await done(await admin.post('/api/filter/rules', { domain: 'ancienne.example.com', action: 'block' }))).toMatchObject({ state: 'pending', parts: [{ reason: 'old_layout' }] })
    await deploy(); expect(file('zones/db.rpzr')).toContain('ancienne.example.com')
  })
})

describe('adresses IP', () => {
  it('réservation DHCP : ajoutée puis retirée en direct, sans toucher au reste de Kea', async () => {
    const r = await admin.post(`/api/dhcp/scopes/${scope}/reservations`, { mac: '02:00:00:00:00:01', ip: '10.30.0.21', hostname: 'imprimante' })
    expect(await done(r)).toMatchObject({ state: 'applied', parts: [{ part: 'dhcp', target: `dhcp:${scope}`, state: 'applied' }] })
    expect(kea()[0].reservations).toEqual([{ 'hw-address': '02:00:00:00:00:01', 'ip-address': '10.30.0.21', hostname: 'imprimante' }]); expect(await pending()).toBe(false)
    expect((await rows("select content from rendered_configs where name = 'kea-dhcp4.conf'"))[0].content).toContain('10.30.0.21')   // copie pour le nœud secondaire
    expect((await done(await admin.del(`/api/dhcp/reservations/${r.json.id}`))).state).toBe('applied'); expect(kea()[0].reservations).toEqual([]); expect(await pending()).toBe(false)
  })
  it('adresse ajoutée dans l\'IPAM avec un nom : A et PTR publiés, zones à jour', async () => {
    const r = await admin.post(`/api/ipam/subnets/${sub}/addresses`, { ip: '10.30.0.30', status: 'used', hostname: 'web', dns_zone_id: zone })
    const v = await done(r); expect(v.state).toBe('applied'); expect(v.parts.map((p: any) => p.detail).sort()).toEqual(['0.30.10.in-addr.arpa', 'lab.test'])
    expect(file('zones/db.lab.test')).toContain('\nweb IN A 10.30.0.30\n'); expect(file('zones/db.0.30.10.in-addr.arpa')).toContain('\n30 IN PTR web.lab.test.\n')
    expect((await rows('select dirty from dns_zones')).every((x) => !x.dirty)).toBe(true); expect(await pending()).toBe(false)
  })
  it('adresse « DHCP » avec MAC et nom : réservation et DNS ensemble ; modification de la MAC suivie', async () => {
    const r = await admin.post(`/api/ipam/subnets/${sub}/addresses`, { ip: '10.30.0.31', status: 'dhcp', mac: '02:00:00:00:00:31', hostname: 'poste', dns_zone_id: zone })
    const v = await done(r); expect(v.state).toBe('applied'); expect(new Set(v.parts.map((p: any) => p.part))).toEqual(new Set(['dhcp', 'dns']))
    expect((await done(await admin.put(`/api/ipam/addresses/${r.json.id}`, { mac: '02:00:00:00:00:32' }))).state).toBe('applied'); expect(kea()[0].reservations[0]['hw-address']).toBe('02:00:00:00:00:32')
    expect((await done(await admin.put(`/api/ipam/addresses/${r.json.id}`, { description: 'bureau 12' }))).state).toBe('none')
  })
  it('adresse sans nom ni MAC, ou prochaine libre : rien à appliquer, aucune demande à root', async () => {
    const n = fake.runs
    expect((await admin.post(`/api/ipam/subnets/${sub}/addresses`, { ip: '10.30.0.40' })).json.live).toBeUndefined(); expect((await admin.post(`/api/ipam/subnets/${sub}/next`, {})).json.live).toBeUndefined()
    await sleep(300); expect(fake.runs).toBe(n)
  })
  it('alias puis libération de l\'adresse : publiés puis retirés', async () => {
    const id = (await rows("select id from addresses where hostname = 'web'"))[0].id
    const a = await admin.post(`/api/ipam/addresses/${id}/aliases`, { name: 'www' }); expect((await done(a)).state).toBe('applied'); expect(file('zones/db.lab.test')).toContain('\nwww IN CNAME web.lab.test.\n')
    expect((await done(await admin.put(`/api/ipam/addresses/${id}/aliases/${a.json.id}`, { name: 'site' }))).state).toBe('applied'); expect(file('zones/db.lab.test')).toContain('\nsite IN CNAME'); expect(file('zones/db.lab.test')).not.toContain('\nwww IN')
    expect((await done(await admin.post(`/api/ipam/addresses/${id}/release`, { dns: true }))).state).toBe('applied')
    expect(file('zones/db.lab.test')).not.toMatch(/\n(web|site) IN/); expect(file('zones/db.0.30.10.in-addr.arpa')).not.toContain('\n30 IN PTR'); expect(await pending()).toBe(false)
  })
})

describe('ce que quelqu\'un d\'autre prépare n\'est jamais publié', () => {
  it('enregistrement DNS, plage, option, étendue et zone en attente restent en attente', async () => {
    await deploy()
    // préparés, pas déployés
    await admin.post('/api/dns/records', { zone_id: zone, name: 'bascule', type: 'A', rdata: '10.30.0.99' })
    await admin.post(`/api/dhcp/scopes/${scope}/pools`, { start: '10.30.0.210', end: '10.30.0.220' })
    await admin.put(`/api/dhcp/scopes/${scope}`, { name: null, lease_time: 600, enabled: true, options: { routers: ['10.30.0.1'] } })
    const z2 = (await admin.post('/api/dns/zones', { name: 'neuve.test', type: 'primary' })).json.id
    const s2 = (await admin.post('/api/ipam/subnets', { cidr: '10.31.0.0/24', name: 'Neuf' })).json.id, sc2 = (await admin.post('/api/dhcp/scopes', { subnet_id: s2, lease_time: 3600, enabled: true, options: {} })).json.id
    const conf = file('named.conf.zones')
    const v = await done(await admin.post(`/api/ipam/subnets/${sub}/addresses`, { ip: '10.30.0.50', status: 'dhcp', mac: '02:00:00:00:00:50', hostname: 'nas', dns_zone_id: zone }))
    expect(v.state).toBe('applied')
    expect(file('zones/db.lab.test')).toContain('\nnas IN A 10.30.0.50\n'); expect(file('zones/db.lab.test')).not.toContain('bascule')
    const sn = kea(); expect(sn).toHaveLength(1); expect(sn[0].pools).toEqual([{ pool: '10.30.0.100 - 10.30.0.200' }]); expect(sn[0]['valid-lifetime']).toBe(3600); expect(sn[0]['option-data']).toEqual([])
    expect(sn[0].reservations.map((x: any) => x['ip-address'])).toContain('10.30.0.50')
    expect((await done(await admin.post('/api/filter/rules', { domain: 'pendant.example.com', action: 'block' }))).state).toBe('applied'); expect(file('named.conf.zones')).toBe(conf)
    expect(await pending()).toBe(true); expect((await rows('select dirty from dns_zones where id = $1', [zone]))[0].dirty).toBe(true); expect((await rows('select dirty from dns_zones where id = $1', [rev]))[0].dirty).toBe(false)
    // dans une étendue ou une zone pas encore déployée : le dire, et attendre
    expect(await done(await admin.post(`/api/dhcp/scopes/${sc2}/reservations`, { mac: '02:00:00:00:00:51', ip: '10.31.0.5' }))).toMatchObject({ state: 'pending', parts: [{ reason: 'scope_not_deployed' }] })
    const p = await done(await admin.post(`/api/ipam/subnets/${sub}/addresses`, { ip: '10.30.0.52', status: 'used', hostname: 'tot', dns_zone_id: z2 }))
    expect(p.state).toBe('partial'); expect(p.parts.find((x: any) => x.state === 'pending')).toMatchObject({ reason: 'zone_not_deployed', detail: 'neuve.test' })
  })
  it('le déploiement complet publie ensuite tout, avec un numéro de série plus grand', async () => {
    const serial = () => Number(/\( (\d+)/.exec(file('zones/db.lab.test'))![1]), s0 = serial()
    for (const [name, type, rdata] of [['@', 'NS', 'ns1.lab.test.']]) await admin.post('/api/dns/records', { zone_id: (await rows("select id from dns_zones where name = 'neuve.test'"))[0].id, name, type, rdata })
    await deploy()
    expect(file('zones/db.lab.test')).toContain('\nbascule IN A 10.30.0.99\n'); expect(file('zones/db.lab.test')).toContain('\nnas IN A 10.30.0.50\n'); expect(serial()).toBeGreaterThan(s0); expect(kea()).toHaveLength(2); expect(await pending()).toBe(false)
  })
})

describe('refus et pannes', () => {
  it('root refuse : fichiers remis, modification « à déployer », motif rendu', async () => {
    const rpz = file('zones/db.rpzr'); fake.ok = false; fake.message = 'BIND ne redémarre pas (retour arrière automatique effectué)'
    const v = await done(await admin.post('/api/filter/rules', { domain: 'refus.example.com', action: 'block' }))
    expect(v).toMatchObject({ state: 'failed', parts: [{ state: 'failed', reason: 'reload_failed', detail: 'BIND ne redémarre pas (retour arrière automatique effectué)' }] })
    expect(file('zones/db.rpzr')).toBe(rpz); expect(await pending()).toBe(true); expect((await admin.get('/api/cockpit/summary')).json.pending).toBeGreaterThan(0)
    const d = await done(await admin.post(`/api/ipam/subnets/${sub}/addresses`, { ip: '10.30.0.60', status: 'dhcp', mac: '02:00:00:00:00:60', hostname: 'refuse', dns_zone_id: zone }))
    expect(d.state).toBe('failed'); expect(file('zones/db.lab.test')).not.toContain('refuse'); expect(JSON.stringify(kea())).not.toContain('10.30.0.60'); expect((await rows('select dirty from dns_zones where id = $1', [zone]))[0].dirty).toBe(true)
    fake.ok = true; fake.message = 'configuration appliquée'; await deploy(); expect(file('zones/db.rpzr')).toContain('refus.example.com'); expect(file('zones/db.lab.test')).toContain('refuse IN A'); expect(await pending()).toBe(false)
  })
  it('root ne répond pas : « sans confirmation », jamais « appliqué »', async () => {
    fake.on = false
    expect((await done(await admin.post('/api/filter/rules', { domain: 'silence.example.com', action: 'block' }))).state).toBe('unconfirmed')
    fake.on = true; await deploy()
  })
  it('fichiers déposés qui ne sont plus ceux du dernier déploiement : rien n\'est retouché', async () => {
    const f = file('kea-dhcp4.conf'); writeFileSync(join(GEN, 'kea-dhcp4.conf'), f.replace('3600', '3601'))
    expect(await done(await admin.post(`/api/dhcp/scopes/${scope}/reservations`, { mac: '02:00:00:00:00:70', ip: '10.30.0.70' }))).toMatchObject({ state: 'pending', parts: [{ reason: 'baseline' }] })
    expect(file('kea-dhcp4.conf')).toContain('3601'); await deploy(); expect(file('kea-dhcp4.conf')).toContain('10.30.0.70')
  })
})

describe('droits', () => {
  const token = async () => (await admin.post('/api/tokens', { name: `outil-${Date.now()}`, role: 'operator', expiresDays: 30 })).json.token
  const byToken = (tok: string, mac: string, ip: string) => anon.req('POST', `/api/dhcp/scopes/${scope}/reservations`, { mac, ip }, { authorization: `Bearer ${tok}` })
  const cron = async () => (await rows("select count(*)::int n from audit_log where action = 'config_live' and username like '%planificateur%'"))[0].n
  it('par défaut, un opérateur applique en direct, sous son nom ; un jeton d\'API de rôle opérateur aussi ; un lecteur n\'écrit pas ; le déploiement complet reste à l\'administrateur', async () => {
    expect((await done(await oper.post('/api/filter/rules', { domain: 'oper0.example.com', action: 'block' }))).state).toBe('applied'); expect(file('zones/db.rpzr')).toContain('oper0.example.com')
    expect((await rows("select username from audit_log where action = 'config_live' order by id desc limit 1"))[0].username).toBe('oper')
    expect((await done(await byToken(await token(), '02:00:00:00:00:79', '10.30.0.79'))).state).toBe('applied'); expect(JSON.stringify(kea())).toContain('10.30.0.79')
    code(await viewer.post('/api/filter/rules', { domain: 'lect.example.com', action: 'block' }), 403, 'forbidden'); code(await oper.post('/api/system/apply', { deploy: true }), 403, 'forbidden')
  })
  it('« administrateurs seulement » : l\'opérateur et le jeton attendent, et la réponse le dit', async () => {
    expect((await admin.put('/api/system/live', { filter: 'admin', addresses: 'admin' })).json).toEqual({ filter: 'admin', addresses: 'admin' }); const n = fake.runs
    expect((await oper.post('/api/filter/rules', { domain: 'oper.example.com', action: 'block' })).json.live).toEqual({ state: 'pending', reason: 'role' })
    expect((await byToken(await token(), '02:00:00:00:00:80', '10.30.0.80')).json.live).toEqual({ state: 'pending', reason: 'role' })
    await sleep(400); expect(fake.runs).toBe(n); expect(file('zones/db.rpzr')).not.toContain('oper.example.com')
    expect((await done(await admin.post('/api/filter/rules', { domain: 'admin2.example.com', action: 'block' }))).state).toBe('applied')
  })
  it('ancien « autoDeploy » du cockpit : vrai = pour tous, faux = administrateurs et opérateurs ; un réglage plus strict n\'est pas élargi', async () => {
    await admin.put('/api/cockpit/settings', { retentionDays: 7, anonymize: 'none', autoDeploy: false }); expect((await admin.get('/api/system/live')).json).toEqual({ filter: 'admin', addresses: 'admin' })
    await admin.put('/api/cockpit/settings', { retentionDays: 7, anonymize: 'none', autoDeploy: true }); expect((await admin.get('/api/system/live')).json).toEqual({ filter: 'all', addresses: 'admin' }); expect((await admin.get('/api/cockpit/settings')).json.autoDeploy).toBe(true)
    await admin.put('/api/cockpit/settings', { retentionDays: 7, anonymize: 'none', autoDeploy: false }); expect((await admin.get('/api/system/live')).json).toEqual({ filter: 'operator', addresses: 'admin' })
  })
  it('mise à jour planifiée des listes : elle attend un déploiement par défaut ; « pour tous » : appliquée seule', async () => {
    let body = 'premier.liste.example\n'
    const feed = http.createServer((_q, r) => { r.writeHead(200, { 'content-type': 'text/plain' }); r.end(body) }); await new Promise<void>((ok) => feed.listen(0, '127.0.0.1', ok))
    try {
      const id = (await admin.post('/api/filter/lists', { name: 'Distante', category: 'ads', format: 'domains', enabled: true, source_url: `http://127.0.0.1:${(feed.address() as any).port}/l.txt` })).json.id; expect(id).toBeTypeOf('number')
      await admin.put('/api/system/live', { filter: 'operator', addresses: 'operator' }); const n = fake.runs
      expect((await admin.post('/api/filter/auto-update/run')).json).toMatchObject({ updated: 1, failed: 0 }); await sleep(500)
      expect(fake.runs).toBe(n); expect(await cron()).toBe(0); expect(file('zones/db.rpz')).not.toContain('premier.liste.example')
      await admin.put('/api/system/live', { filter: 'all', addresses: 'operator' }); body = 'second.liste.example\n'
      expect((await admin.post('/api/filter/auto-update/run')).json).toMatchObject({ updated: 1, failed: 0 }); await until(async () => (await cron()) === 1)
      expect(file('zones/db.rpz')).toContain('second.liste.example'); await admin.put('/api/system/live', { filter: 'operator', addresses: 'operator' })
    } finally { feed.close() }
  })
  it('désactivé : tout attend un déploiement, et la réponse le dit', async () => {
    await admin.put('/api/system/live', { filter: 'off', addresses: 'off' }); const n = fake.runs
    expect((await admin.post('/api/filter/rules', { domain: 'off.example.com', action: 'block' })).json.live).toEqual({ state: 'pending', reason: 'off' })
    expect((await admin.post(`/api/dhcp/scopes/${scope}/reservations`, { mac: '02:00:00:00:00:81', ip: '10.30.0.81' })).json.live).toEqual({ state: 'pending', reason: 'off' })
    await sleep(400); expect(fake.runs).toBe(n); expect(await pending()).toBe(true)
    await admin.put('/api/cockpit/settings', { retentionDays: 14, anonymize: 'none' }); expect((await admin.get('/api/system/live')).json).toEqual({ filter: 'off', addresses: 'off' })   // un autre réglage du cockpit n'y touche pas
  })
})
