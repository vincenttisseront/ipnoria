// Mise à jour automatique des listes de blocage et dédoublonnage (serveur CONSTRUIT, PostgreSQL réel, vrai serveur HTTP de listes).
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, mkdtempSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const PORT = 3494, BASE = `http://127.0.0.1:${PORT}`, DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const TMP = mkdtempSync(join(tmpdir(), 'ddi-fa-')), GEN = join(TMP, 'gen')
let srv: ChildProcess, db: pg.Client, srvLog = '', feed: http.Server, feedPort = 0
const bodies: Record<string, string | number> = { '/a.txt': 'ads.example.com\nx.ads.example.com\n*.tracker.example.org\nsub.tracker.example.org\n', '/b.txt': 'ads.example.com\nautre.example.net\n', '/cassee.txt': 500 }

class Client {
  cookie = ''; csrf = ''
  async req(method: string, path: string, body?: unknown) {
    const headers: Record<string, string> = { cookie: this.cookie }
    if (body !== undefined) headers['content-type'] = 'application/json'
    if (method !== 'GET' && this.csrf) headers['x-csrf-token'] = this.csrf
    const r = await fetch(BASE + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' })
    for (const c of r.headers.getSetCookie?.() ?? []) { const kv = c.split(';')[0]!; if (kv.startsWith('ddi_session=')) this.cookie = kv }
    const text = await r.text(); let json: any = null; try { json = JSON.parse(text) } catch { /* HTML */ }
    return { status: r.status, json, text }
  }
  get = (p: string) => this.req('GET', p); post = (p: string, b: unknown = {}) => this.req('POST', p, b); put = (p: string, b: unknown) => this.req('PUT', p, b)
  async login(u: string, p: string) { const r = await this.post('/api/auth/login', { username: u, password: p }); if (r.status === 200) this.csrf = r.json.csrf; return r }
}
const admin = new Client(), operator = new Client(), anon = new Client()
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const until = async (fn: () => Promise<boolean>, ms = 30000) => { const t = Date.now(); while (Date.now() - t < ms) { try { if (await fn()) return } catch { /* pas encore */ } await sleep(150) } throw new Error('délai dépassé') }
const rows = async (sql: string, p: unknown[] = []) => (await db.query(sql, p)).rows
const entries = async (id: number) => (await rows('select domain from block_entries where list_id = $1 order by domain', [id])).map((r) => r.domain as string)

beforeAll(async () => {
  expect(existsSync('.output/server/index.mjs'), 'lancer « nuxt build » avant les tests').toBe(true)
  feed = http.createServer((q, r) => { const b = bodies[q.url ?? '']; if (typeof b === 'string') { r.writeHead(200, { 'content-type': 'text/plain' }); r.end(b) } else { r.writeHead(typeof b === 'number' ? b : 404); r.end() } })
  await new Promise<void>((ok) => feed.listen(0, '127.0.0.1', ok)); feedPort = (feed.address() as any).port
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL, DDI_ALLOW_PRIVATE_FETCH: '1', DDI_FILTER_UPDATE_MS: '0',
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: GEN } })
  srv.stdout!.on('data', (d) => { srvLog += d }); srv.stderr!.on('data', (d) => { srvLog += d })
  await until(async () => (await fetch(BASE + '/api/health')).status === 200)
  expect((await anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })).status).toBe(200)
  expect((await admin.login('admin', PW)).status).toBe(200)
  await admin.post('/api/users', { username: 'oper', role: 'operator', password: PW })
  expect((await operator.login('oper', PW)).status).toBe(200)
}, 120000)
afterAll(async () => { srv?.kill('SIGTERM'); feed?.close(); await db?.end() })

describe('listes : dédoublonnage et jokers', () => {
  let A = 0, B = 0
  it('l’import ne garde qu’une référence par domaine et écarte les sous-domaines d’un domaine ou d’un joker présent', async () => {
    A = (await admin.post('/api/filter/lists', { name: 'A', category: 'ads', source_url: `http://127.0.0.1:${feedPort}/a.txt`, format: 'domains' })).json.id
    const r = await admin.post(`/api/filter/lists/${A}/update`)
    expect(r.status, srvLog.slice(-800)).toBe(200)
    expect(await entries(A)).toEqual(['ads.example.com', 'tracker.example.org'])
    expect(r.json).toMatchObject({ entries: 2, covered: 2 })
  })
  it('une règle sous un domaine déjà bloqué (liste ou règle) n’est pas ajoutée ; un joker est accepté', async () => {
    const r1 = await admin.post('/api/filter/rules', { domain: 'deep.sub.ads.example.com', action: 'block' })
    expect(r1.json).toMatchObject({ id: null, result: 'covered' })
    expect((await admin.post('/api/filter/rules', { domain: '*.mauvais.example.net', action: 'block' })).json.result).toBe('created')
    expect((await admin.post('/api/filter/rules', { domain: 'x.mauvais.example.net', action: 'block' })).json.result).toBe('covered')
    expect((await rows("select domain from filter_rules order by domain")).map((r) => r.domain)).toEqual(['mauvais.example.net'])
    // une exception autorisée plus spécifique reste possible puis le blocage plus précis aussi
    expect((await admin.post('/api/filter/rules', { domain: 'ok.ads.example.com', action: 'allow' })).json.result).toBe('created')
    expect((await admin.post('/api/filter/rules', { domain: 'z.ok.ads.example.com', action: 'block' })).json.result).toBe('created')
  })
  it('l’ajout en masse compte les domaines déjà couverts', async () => {
    const r = await admin.post('/api/filter/rules/bulk', { domains: ['a.test.example.org', '*.test.example.org', 'b.a.test.example.org', 'ads.example.com', 'pas un domaine'], action: 'block' })
    expect(r.json).toMatchObject({ added: 1, covered: 3, invalid: 1 })
  })
  it('la zone RPZ générée n’a qu’une référence par domaine (named-checkzone passe)', async () => {
    B = (await admin.post('/api/filter/lists', { name: 'B', category: 'ads', source_url: `http://127.0.0.1:${feedPort}/b.txt`, format: 'domains' })).json.id
    expect((await admin.post(`/api/filter/lists/${B}/update`)).status).toBe(200)   // « ads.example.com » est aussi dans la liste A
    expect((await admin.put('/api/filter/settings', { rpzEnabled: true, rpzAction: 'nxdomain', sinkhole4: '0.0.0.0', sinkhole6: '::' })).status).toBe(200)
    const r = (await admin.get('/api/system/render')).json
    const rpz: string = r.files.find((f: any) => f.path === 'zones/db.rpz').content
    const names = rpz.split('\n').filter((l) => l.includes(' IN CNAME .')).map((l) => l.split(' ')[0])
    expect(names.filter((n: string) => n === 'ads.example.com')).toHaveLength(1)                 // dans les listes A et B : une seule référence
    expect(names).toEqual(expect.arrayContaining(['ads.example.com', '*.ads.example.com', 'tracker.example.org']))
    expect(names).not.toContain('x.ads.example.com'); expect(names).not.toContain('sub.tracker.example.org')   // sous-domaines déjà couverts
    // 0.28.0 : les règles saisies sont dans leur propre zone, consultée avant celle des listes ; l'exception et le blocage plus précis y restent
    const rules: string = r.files.find((f: any) => f.path === 'zones/db.rpzr').content
    expect(rules).toContain('ok.ads.example.com IN CNAME rpz-passthru.'); expect(rules).toContain('\nz.ok.ads.example.com IN CNAME .\n'); expect(rules).toContain('\nmauvais.example.net IN CNAME .\n'); expect(rpz).not.toContain('passthru')
  })
})

describe('mise à jour automatique quotidienne', () => {
  it('désactivée par défaut ; réservée à l’administrateur pour la modifier', async () => {
    expect((await admin.get('/api/filter/auto-update')).json).toMatchObject({ enabled: false, hour: 3, last: null })
    expect((await operator.put('/api/filter/auto-update', { enabled: true, hour: 4 })).status).toBe(403)
    expect((await operator.post('/api/filter/auto-update/run')).status).toBe(403)
    expect((await admin.put('/api/filter/auto-update', { enabled: true, hour: 24 })).status).toBe(400)
    expect((await admin.put('/api/filter/auto-update', { enabled: true, hour: 4 })).status).toBe(200)
  })
  it('un passage met à jour les listes modifiées, laisse les autres, et garde les entrées d’une liste en échec', async () => {
    const bad = (await admin.post('/api/filter/lists', { name: 'Cassée', category: 'ads', source_url: `http://127.0.0.1:${feedPort}/cassee.txt`, format: 'domains' })).json.id
    await db.query("insert into block_entries (list_id, domain) values ($1, 'garde.example.com')", [bad])
    bodies['/a.txt'] = 'ads.example.com\nnouveau.example.org\n'
    const r = await admin.post('/api/filter/auto-update/run')
    expect(r.status, srvLog.slice(-800)).toBe(200)
    expect(r.json).toMatchObject({ updated: 1, unchanged: 1, failed: 1, errors: [{ list: 'Cassée', code: 'http_status' }] })
    const A = (await rows("select id from block_lists where name = 'A'"))[0].id
    expect(await entries(A)).toEqual(['ads.example.com', 'nouveau.example.org'])
    expect(await entries(bad)).toEqual(['garde.example.com'])
    expect((await rows('select last_error from block_lists where id = $1', [bad]))[0].last_error).toBe('http_status')
    expect((await admin.get('/api/filter/auto-update')).json.last).toMatchObject({ updated: 1, failed: 1 })
    expect((await rows("select username, detail from audit_log where action = 'filter_lists_auto_update'"))[0]).toMatchObject({ username: 'planificateur' })
    expect(Number((await rows("select value->>'n' n from settings where key = 'filter_changes'"))[0].n)).toBeGreaterThan(0)   // à déployer
  })
  it('un second passage sans changement n’écrit rien', async () => {
    const r = await admin.post('/api/filter/auto-update/run')
    expect(r.json).toMatchObject({ updated: 0, unchanged: 2, failed: 1 })
  })
})
