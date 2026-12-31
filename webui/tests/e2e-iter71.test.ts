// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, named-checkzone réel) : 0.28.1 — les listes de blocage volumineuses ne figent plus la console.
// La zone des listes est lue par blocs et écrite dans un fichier ; son empreinte est retenue. Root est une doublure, comme dans e2e-iter70.
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { depositedSum, renderRpz } from '../server/utils/render'

const PORT = 3510, BASE = `http://127.0.0.1:${PORT}`, DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const TMP = mkdtempSync(join(tmpdir(), 'ddi-s71-')), GEN = join(TMP, 'gen'), STATUS = join(TMP, 'reload-status'); mkdirSync(GEN)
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
const admin = new Client(), anon = new Client()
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

const start = async () => {
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: GEN, DDI_RELOAD_STATUS: STATUS, DDI_LIVE_WAIT_MS: '2500', DDI_FILTER_UPDATE_MS: '0', DDI_CONFIG_WARMUP_MS: '0', DDI_QUERY_LOG: join(TMP, 'aucun.log') } })
  srv.stdout!.on('data', (d) => { srvLog += d }); srv.stderr!.on('data', (d) => { srvLog += d })
  await until(async () => (await fetch(BASE + '/api/health')).status === 200)
}
const stop = async () => { const gone = new Promise((r) => srv.once('exit', r)); srv.kill('SIGTERM'); await gone }
const list = async (name: string, content: string, enabled = true) => {
  const id = (await admin.post('/api/filter/lists', { name, category: 'ads', format: 'domains', enabled })).json.id as number
  const r = await admin.post(`/api/filter/lists/${id}/import`, { content }); expect(r.status, r.text).toBe(200); if (r.json.live?.ticket) await done(r)
  return id
}
const toggle = (id: number, name: string, enabled: boolean) => admin.put(`/api/filter/lists/${id}`, { name, category: 'ads', format: 'domains', enabled })
const dashboard = async () => { const t = Date.now(), r = await admin.get('/api/dashboard'); return { ms: Date.now() - t, config: r.json.config } }
const settled = async () => { let c: any; await until(async () => { c = (await dashboard()).config; return !c.checking }, 60000); return c }
/** Plus longue attente d'une requête sans calcul (« /health ») pendant une opération. */
async function worst<T>(op: () => Promise<T>): Promise<{ ms: number; out: T }> {
  let over = false, ms = 0
  const probe = (async () => { while (!over) { const t = Date.now(); await fetch(BASE + '/api/health'); ms = Math.max(ms, Date.now() - t); await sleep(20) } })()
  try { return { out: await op(), get ms() { return ms } } } finally { over = true; await probe }
}
const domains = (p: string) => file(p).split('\n').slice(4).filter((l) => l && !l.startsWith('*.')).map((l) => l.split(' ')[0]).sort()
const OPTS = { zone: 'rpz.ddibuntu.local', action: 'nxdomain' as const }
let ads = 0, more = 0

beforeAll(async () => {
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  await start()
  expect((await anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })).status, srvLog.slice(-1500)).toBe(200)
  expect((await admin.login('admin', PW)).status).toBe(200)
  root = setInterval(() => {   // ddibuntu-reload, en deux lignes
    if (!fake.on || !existsSync(join(GEN, '.deployed'))) return
    const m = file('.deployed').trim(); if (!m || m === fake.seen) return
    fake.seen = m; fake.runs++; writeFileSync(STATUS, `at=${Math.floor(Date.now() / 1000)}\nok=${fake.ok ? 1 : 0}\nmarker=${m}\nmessage=${fake.message}\n`)
  }, 80)
  await admin.put('/api/filter/settings', { rpzEnabled: true, rpzAction: 'nxdomain', sinkhole4: '0.0.0.0', sinkhole6: '::' })
  ads = await list('ads', 'pub.example\nx.pub.example.net\na-b.example.org\nsuivi.example.com\n'); more = await list('more', 'pub.example.net\nc.a-b.example.org\nb.example.org\npub.example\n')
}, 120000)
afterAll(async () => { clearInterval(root); srv?.kill('SIGTERM'); await db?.end(); rmSync(TMP, { recursive: true, force: true }) })

describe('zone des listes écrite par blocs', () => {
  it('même contenu que le rendu en mémoire : une ligne par domaine, sans doublon ni sous-domaine déjà couvert par une autre liste', async () => {
    await deploy()
    const all = (await rows('select domain from block_entries')).map((r) => r.domain)
    expect(domains('zones/db.rpz')).toEqual(['a-b.example.org', 'b.example.org', 'pub.example', 'pub.example.net', 'suivi.example.com'])
    expect(depositedSum('rpz', file('zones/db.rpz'))).toBe(depositedSum('rpz', renderRpz({ ...OPTS, serial: 9 }, all, [])))
    expect(readdirSync(join(GEN, '.work'))).toEqual([]); expect(readdirSync(join(GEN, 'zones')).sort()).toEqual(['db.rpz', 'db.rpzr'])   // aucun fichier de travail oublié
    expect(await pending()).toBe(false)
  })
  it('aperçu des fichiers : premières lignes et nombre réel de lignes', async () => {
    const f = (await admin.get('/api/system/render')).json.files.find((x: any) => x.path === 'zones/db.rpz')
    expect(f).toMatchObject({ kind: 'rpz', lines: 14, truncated: false }); expect(f.content).toContain('pub.example.net IN CNAME .')
  })
  it('liste coupée puis réactivée en direct : le fichier suit, l’état revient à « rien à déployer »', async () => {
    expect((await done(await toggle(more, 'more', false))).state).toBe('applied'); expect(domains('zones/db.rpz')).toEqual(['a-b.example.org', 'pub.example', 'suivi.example.com', 'x.pub.example.net']); expect(await pending()).toBe(false)
    expect((await done(await toggle(more, 'more', true))).state).toBe('applied'); expect(domains('zones/db.rpz')).toHaveLength(5); expect(readdirSync(join(GEN, '.work'))).toEqual([])
    expect((await done(await toggle(more, 'more', true))).state).toBe('none')   // rien n'a changé : rien n'est redéposé
  })
  it('refus de root : l’ancien fichier revient, à l’octet près, et la modification reste à déployer', async () => {
    const was = file('zones/db.rpz'); Object.assign(fake, { ok: false, message: 'refusé' })
    expect(await done(await toggle(more, 'more', false))).toMatchObject({ state: 'failed', parts: [{ part: 'filter', reason: 'reload_failed' }] })
    expect(file('zones/db.rpz')).toBe(was); expect(await pending()).toBe(true); expect(readdirSync(join(GEN, '.work'))).toEqual([])
    Object.assign(fake, { ok: true, message: 'configuration appliquée' }); expect((await done(await toggle(more, 'more', true))).state).toBe('none'); expect(await pending()).toBe(false)
  })
  it('une entrée de liste sous un domaine autorisé reste bloquée, y compris quand la liste change', async () => {
    expect((await done(await admin.post('/api/filter/rules', { domain: 'example.net', action: 'allow' }))).state).toBe('applied')
    expect(file('zones/db.rpzr')).toContain('example.net IN CNAME rpz-passthru.'); expect(domains('zones/db.rpzr')).toContain('pub.example.net')
    await done(await toggle(more, 'more', false)); expect(domains('zones/db.rpzr')).toContain('x.pub.example.net'); expect(domains('zones/db.rpzr')).not.toContain('pub.example.net')
    await done(await toggle(more, 'more', true)); expect(domains('zones/db.rpzr')).toContain('pub.example.net'); expect(await pending()).toBe(false)
  })
})

describe('après une mise à jour depuis la 0.28.0', () => {
  it('le dernier déploiement est reconnu (empreinte de l’ancien format, lignes dans un autre ordre) et une liste s’applique en direct sans redéployer', async () => {
    const all = (await rows('select domain from block_entries order by domain')).map((r) => r.domain), text = renderRpz({ ...OPTS, serial: 1798000000 }, all, [])
    await stop()
    writeFileSync(join(GEN, 'zones/db.rpz'), text)
    await db.query("update deployments set files = files || jsonb_build_object('zones/db.rpz', $1::text) where id = (select max(id) from deployments)", [depositedSum('rpz', text)])
    await db.query("delete from settings where key = 'rpz_lists_known'"); await db.query("update filter_rules set domain = domain")   // le compteur avance, rien ne change
    await start()
    expect(await settled()).toMatchObject({ pending: false }); expect(await pending()).toBe(false)
    expect((await done(await toggle(more, 'more', false))).state).toBe('applied'); expect(domains('zones/db.rpz')).toHaveLength(4)
    expect((await rows('select files from deployments order by id desc limit 1'))[0].files['zones/db.rpz']).toMatch(/^b1:/)
    await done(await toggle(more, 'more', true))
  })
})

describe('grande liste : la console répond toujours', () => {
  it('ni la comparaison, ni l’application en direct, ni un déploiement ne figent la console', async () => {
    const id = (await admin.post('/api/filter/lists', { name: 'grande', category: 'ads', format: 'domains', enabled: false })).json.id
    await db.query("insert into block_entries (list_id, domain) select $1, 'd' || g || '.liste' || (g % 997) || '.example' from generate_series(1, 400000) g", [id]); await db.query('update block_lists set entries = 400000, updated_at = now() where id = $1', [id])
    const live = await worst(async () => done(await toggle(id, 'grande', true)))
    expect(live.out).toMatchObject({ state: 'applied' }); expect(domains('zones/db.rpz')).toHaveLength(400005)
    await db.query("delete from settings where key = 'rpz_lists_known'"); await stop(); await start()
    const first = await dashboard(); expect(first.ms).toBeLessThan(2000)   // rien n'est encore connu : la page n'attend pas la fin de la lecture
    const cmp = await worst(settled); expect(cmp.out.pending).toBe(false)
    const dep = await worst(deploy)
    for (const r of [live, cmp, dep]) expect(r.ms, `en direct ${live.ms} ms, comparaison ${cmp.ms} ms, déploiement ${dep.ms} ms`).toBeLessThan(1000)
    const f = (await admin.get('/api/system/render')).json.files.find((x: any) => x.path === 'zones/db.rpz'); expect(f).toMatchObject({ lines: 4 + 2 * 400005, truncated: true }); expect(f.content.split('\n').length).toBeLessThanOrEqual(400)
  }, 180000)
  it('après un redémarrage, l’état est exact dès la première page : l’empreinte des listes est retenue', async () => {
    await db.query('update filter_rules set domain = domain'); await stop(); await start()
    const d = await dashboard(); expect(d.config).toMatchObject({ pending: false }); expect(d.config.checking).toBeUndefined(); expect(d.ms).toBeLessThan(1000)
  })
  it('importer une grande liste ne fige pas la console', async () => {
    const id = (await admin.post('/api/filter/lists', { name: 'import', category: 'ads', format: 'hosts', enabled: false })).json.id
    const content = Array.from({ length: 300_000 }, (_, i) => `0.0.0.0 i${i}.site${i % 499}.example`).join('\n')
    const r = await worst(() => admin.post(`/api/filter/lists/${id}/import`, { content })); expect(r.out.json).toMatchObject({ entries: 300_000 }); expect(r.ms).toBeLessThan(1000)
  }, 60000)
})
