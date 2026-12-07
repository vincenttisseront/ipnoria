// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, VRAI Samba AD source en LDAPS, VRAI script root et VRAI domaine cible) : B5.0 — reprise
// de l'annuaire. Droits ; refus sans domaine sur le nœud, sans source, avec un mauvais mot de passe (rien n'est déposé) ; aperçu : plan lu dans
// la source (sans écriture : uSN inchangé), gardé sur le nœud et déposé à l'identique, calculé par root SANS écrire dans la cible ;
// application refusée pour une autre empreinte, acceptée pour celle de l'aperçu (comptes créés désactivés, UPN dans le domaine cible, OU,
// groupes imbriqués), puis refusée une seconde fois (aperçu consommé) ; rejeu après une modification de la source (seul l'écart est appliqué) ;
// conflits réels avec les groupes du domaine cible ; mot de passe du compte de lecture jamais conservé. Sans les prérequis de
// tests/samba-lab.sh (root, samba, ldap-utils, hôte dc1.lab.test), la partie « vrai AD » est ignorée.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const PORT = 3497, BASE = `http://127.0.0.1:${PORT}`
const DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const ROOT = resolve(__dirname, '../..'), TMP = mkdtempSync(join(tmpdir(), 'ddi-e67-')), LAB = join(TMP, 'lab')
const ADM = 'administrator@lab.test', ADMPW = 'Passw0rd-Lab-1!', READER = 'svc-radius@lab.test', READPW = 'Passw0rd-svc-radius-1!'
const GEN = join(TMP, 'gen'), RUN = join(TMP, 'run'), STATE = join(TMP, 'state'), SDIR = join(STATE, 'samba'), TDB = join(SDIR, 'private/sam.ldb')
let srv: ChildProcess, db: pg.Client, srvLog = '', lab = false, target = false, CA = ''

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
const code = (r: { status: number; json: any; text?: string }, status: number, c: string) => expect([r.status, r.json?.data?.code], r.text).toEqual([status, c])
const admin = new Client(), viewer = new Client(), anon = new Client(), oper = new Client()
const until = async (fn: () => Promise<boolean>, ms = 30000) => { const t = Date.now(); while (Date.now() - t < ms) { try { if (await fn()) return } catch { /* pas encore */ } await new Promise((r) => setTimeout(r, 300)) } throw new Error('délai dépassé') }
const rows = async (q: string) => (await db.query(q)).rows
const PY = ['/usr/bin/python3.12', '/usr/bin/python3'].find((p) => spawnSync(p, ['-c', 'import ldb'], { encoding: 'utf8' }).status === 0) ?? 'python3'
const SAMBA_TOOL = spawnSync('sh', ['-c', 'command -v samba-tool'], { encoding: 'utf8' }).stdout.trim()
const st = (...a: string[]) => spawnSync(PY, [SAMBA_TOOL, ...a, `--configfile=${join(LAB, 'etc/smb.conf')}`], { encoding: 'utf8' })
const tls = { ...process.env, LDAPTLS_CACERT: join(LAB, 'private/tls/ca.pem') }
const ldapmodify = (ldif: string) => spawnSync('ldapmodify', ['-H', 'ldaps://dc1.lab.test', '-D', ADM, '-w', ADMPW], { input: ldif, encoding: 'utf8', env: tls })
/** Objets de la source modifiés depuis cet uSN (DN). */
const changedSince = (usn: string) => spawnSync('ldapsearch', ['-H', 'ldaps://dc1.lab.test', '-x', '-D', ADM, '-w', ADMPW, '-b', 'DC=lab,DC=test', `(uSNChanged>=${Number(usn) + 1})`, 'dn'], { encoding: 'utf8', env: tls }).stdout.split('\n').filter((l) => l.startsWith('dn: ')).map((l) => l.slice(4))
const highestUsn = () => spawnSync('ldapsearch', ['-H', 'ldaps://dc1.lab.test', '-x', '-D', ADM, '-w', ADMPW, '-b', '', '-s', 'base', 'highestCommittedUSN'], { encoding: 'utf8', env: tls }).stdout.match(/highestCommittedUSN: (\d+)/)?.[1]
/** Une valeur d'attribut dans le domaine cible (base locale, comme root). */
const tval = (filter: string, attr: string): string[] => {
  const out = spawnSync('ldbsearch', ['-H', TDB, filter, attr], { encoding: 'utf8' }).stdout.replace(/\n /g, '')
  return out.split('\n').filter((l) => l.startsWith(`${attr}:`)).map((l) => (l.startsWith(`${attr}:: `) ? Buffer.from(l.slice(attr.length + 3), 'base64').toString() : l.slice(attr.length + 2)))
}
const ROOTENV = { ...process.env, DDI_LIBDIR: join(ROOT, 'src/rootfs/usr/local/lib/ddibuntu'), DDI_GENERATED_DIR: GEN, DDI_RUN_DIR: RUN, DDI_STATE_DIR: STATE,
  DDI_SAMBA_RUNDIR: join(TMP, 'srun'), DDI_SAMBA_LOGDIR: join(TMP, 'slog'), DDI_SAMBA_SYSTEMCTL: join(TMP, 'bin/systemctl'), DDI_FW_BIN: join(TMP, 'bin/fw'),
  DDI_SAMBA_BIND_OPTS: join(TMP, 'named.conf.options'), DDI_CLUSTER_CONF: join(TMP, 'cluster.conf'), DDI_SAMBA_LOCK: join(TMP, 'lock'), DDI_SAMBA_PYTHON: PY,
  DDI_CONF_FILE: join(TMP, 'ddibuntu.conf'), DDI_SAMBA_HELPER_ROOTS: TMP }
/** Root traite la demande déposée par la console (comme l'unité .path le ferait). */
const rootRun = (...a: string[]) => spawnSync('bash', [join(ROOT, 'src/rootfs/usr/local/sbin/ddibuntu-samba'), ...(a.length ? a : ['request'])], { encoding: 'utf8', env: ROOTENV, timeout: 300000 })
const mig = async () => (await admin.get('/api/samba/migration')).json

beforeAll(async () => {
  for (const d of [GEN, RUN, STATE, join(TMP, 'bin'), join(TMP, 'srun'), join(TMP, 'slog')]) mkdirSync(d, { recursive: true })
  writeFileSync(join(TMP, 'bin/systemctl'), '#!/bin/bash\nexit 1\n', { mode: 0o755 }); writeFileSync(join(TMP, 'bin/fw'), '#!/bin/bash\nexit 0\n', { mode: 0o755 })
  const l = spawnSync('bash', [join(ROOT, 'tests/samba-lab.sh'), 'start', LAB], { encoding: 'utf8', timeout: 150000 })
  lab = l.status === 0; if (!lab) console.warn(`[e2e-iter67] AD réel ignoré (${l.status}) : ${(l.stderr || l.stdout).trim().split('\n').pop()}`)
  if (lab) {
    CA = readFileSync(join(LAB, 'private/tls/ca.pem'), 'utf8')
    st('ou', 'create', 'OU=Paris,DC=lab,DC=test')
    st('user', 'create', 'eve', 'Passw0rd-eve-1!', '--given-name=Eve', '--surname=Paris', '--userou=OU=Paris')
    ldapmodify('dn: CN=alice Test,CN=Users,DC=lab,DC=test\nchangetype: modify\nreplace: title\ntitle: Comptable\n')
    // domaine cible réel, sans démon : root écrit dans la base locale
    const p = spawnSync(SAMBA_TOOL, ['domain', 'provision', `--targetdir=${SDIR}`, '--realm=new.example.test', '--domain=NEWDOM', '--server-role=dc', '--dns-backend=SAMBA_INTERNAL',
      '--adminpass=Kx7-Target-Passw0rd-9!', '--function-level=2016', '--option=ad dc functional level = 2016'], { encoding: 'utf8', timeout: 180000 })
    target = p.status === 0 && existsSync(TDB)
    if (!target) console.warn(`[e2e-iter67] domaine cible non créé : ${(p.stderr || p.stdout).trim().split('\n').pop()}`)
    else writeFileSync(join(SDIR, 'etc/ipnoria-samba.json'), JSON.stringify({ realm: 'new.example.test', netbios: 'NEWDOM', dc: 'dc1', address: '10.77.9.50', nets: [], level: '2016' }))
  }
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: GEN,
    DDI_SAMBA_STATUS: join(RUN, 'samba-status.json'), DDI_SAMBA_RESULT: join(RUN, 'samba-result.json'), DDI_SAMBA_IMPORT_RESULT: join(RUN, 'samba-import.json') } })
  srv.stdout!.on('data', (d) => { srvLog += d }); srv.stderr!.on('data', (d) => { srvLog += d })
  await until(async () => (await fetch(BASE + '/api/health')).status === 200)
  const su = await anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })
  expect(su.status, `setup : ${su.text}\n${srvLog.slice(-1500)}`).toBe(200)
  expect((await admin.login('admin', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'lect', role: 'viewer', password: PW })).status).toBe(200)
  expect((await viewer.login('lect', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'oper', role: 'operator', password: PW })).status).toBe(200)
  expect((await oper.login('oper', PW)).status).toBe(200)
}, 420000)
afterAll(async () => { srv?.kill('SIGTERM'); spawnSync('bash', [join(ROOT, 'tests/samba-lab.sh'), 'stop', LAB]); await db?.end(); rmSync(TMP, { recursive: true, force: true }) })

const SOURCE = () => ({ urls: ['ldaps://dc1.lab.test'], bindDn: READER, caPem: CA })
let sha = ''

describe('droits et préalables', () => {
  it('réservé à l\'administrateur', async () => {
    for (const cl of [viewer, oper]) {
      code(await cl.post('/api/samba/migration/import/preview', { password: 'x' }), 403, 'forbidden')
      code(await cl.post('/api/samba/migration/import/apply', { sha256: 'a'.repeat(64) }), 403, 'forbidden')
    }
    expect((await anon.post('/api/samba/migration/import/preview', { password: 'x' })).status).toBe(401)
  })
  it('validation des corps', async () => {
    code(await admin.post('/api/samba/migration/import/preview', { password: 'x', autre: 1 }), 400, 'validation')
    code(await admin.post('/api/samba/migration/import/apply', { sha256: 'pas-une-empreinte' }), 400, 'validation')
  })
  it('sans domaine sur ce nœud : refus', async () => {
    code(await admin.post('/api/samba/migration/import/preview', { password: READPW }), 409, 'samba_not_provisioned')
    expect((await mig()).import.provisioned).toBe(false)
  })
  it('domaine publié par root ; sans source : refus', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    rootRun('status')
    expect((await mig()).import).toMatchObject({ provisioned: true, realm: 'new.example.test', plan: null, result: null })
    code(await admin.post('/api/samba/migration/import/preview', { password: READPW }), 409, 'samba_migration_no_source')
  })
  it('mauvais mot de passe : refus, rien n\'est déposé', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    expect((await admin.put('/api/samba/migration/source', SOURCE())).status).toBe(200)
    code(await admin.post('/api/samba/migration/import/preview', { password: 'mauvais' }), 502, 'samba_migration_service_bind')
    expect(existsSync(join(GEN, '.samba-request'))).toBe(false)
    expect(existsSync(join(GEN, 'samba-import-plan.json'))).toBe(false)
  })
})

describe('aperçu puis application (vrai AD source, vrai root, vrai domaine cible)', () => {
  it('aperçu : plan lu sans écrire dans la source, gardé et déposé à l\'identique', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    const usn = highestUsn()
    const r = await admin.post('/api/samba/migration/import/preview', { password: READPW })
    expect(r.status, r.text).toBe(200)
    sha = r.json.plan.sha256
    expect(r.json.plan.stats).toMatchObject({ ous: 1, users: 5, excluded: { disabled: 1 } })   // alice, carol, dave, svc-radius, eve ; bob est désactivé
    // aucune écriture d'Ipnoria ; seul l'annuaire lui-même peut noter la connexion du compte de lecture (lastLogonTimestamp, au plus une fois
    // tous les 14 jours environ : vu au labo à la première liaison réussie)
    expect(changedSince(usn!).filter((dn) => dn !== 'CN=svc-radius Test,CN=Users,DC=lab,DC=test')).toEqual([])
    const stored = readFileSync(join(GEN, 'samba-import-plan.json'), 'utf8')
    expect(readFileSync(join(GEN, 'samba-in/plan.json'), 'utf8')).toBe(stored)
    expect(statSync(join(GEN, 'samba-import-plan.json')).mode & 0o777).toBe(0o640)
    expect(JSON.parse(readFileSync(join(GEN, 'samba-in/import.json'), 'utf8'))).toEqual({ mode: 'preview' })
    expect(stored).not.toContain(READPW)
    code(await admin.post('/api/samba/migration/import/preview', { password: READPW }), 409, 'samba_busy')   // demande pas encore traitée
  })
  it('root : aperçu calculé sans rien écrire dans le domaine cible', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    rootRun()
    const m = await mig()
    expect(m.import.result).toMatchObject({ mode: 'preview', ok: true, sha256: sha, source: 'lab.test', target: 'new.example.test' })
    expect(m.import.result.counts.create).toMatchObject({ ou: 1, user: 5 })
    expect(m.import.result.counts.create.group).toBeGreaterThanOrEqual(4)
    expect(m.import.result.counts.conflict?.group ?? 0).toBeGreaterThanOrEqual(1)            // DnsAdmins, DnsUpdateProxy : déjà dans le domaine cible
    expect(tval('(sAMAccountName=alice)', 'dn')).toEqual([])
  })
  it('application : autre empreinte refusée, puis celle de l\'aperçu', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    code(await admin.post('/api/samba/migration/import/apply', { sha256: 'f'.repeat(64) }), 409, 'samba_import_stale')
    expect((await admin.post('/api/samba/migration/import/apply', { sha256: sha })).status).toBe(200)
    expect(JSON.parse(readFileSync(join(GEN, 'samba-in/import.json'), 'utf8'))).toEqual({ mode: 'apply', sha256: sha })
    rootRun()
    const m = await mig()
    expect(m.import.result, JSON.stringify(m.import.result)).toMatchObject({ mode: 'apply', ok: true })
    expect(tval('(sAMAccountName=alice)', 'userAccountControl')).toEqual(['514'])
    expect(tval('(sAMAccountName=alice)', 'pwdLastSet')).toEqual(['0'])
    expect(tval('(sAMAccountName=alice)', 'userPrincipalName')).toEqual(['alice@new.example.test'])
    expect(tval('(sAMAccountName=alice)', 'title')).toEqual(['Comptable'])
    expect(tval('(sAMAccountName=eve)', 'dn')).toEqual(['CN=Eve Paris,OU=Paris,DC=new,DC=example,DC=test'])
    expect(tval('(sAMAccountName=grp-wifi-it)', 'member').sort()).toEqual(['CN=alice Test,CN=Users,DC=new,DC=example,DC=test', 'CN=dave Test,CN=Users,DC=new,DC=example,DC=test'])
    expect(tval('(sAMAccountName=grp-wifi)', 'member')).toEqual(['CN=grp-wifi-it,CN=Users,DC=new,DC=example,DC=test'])   // PC001$ n'est pas repris
    expect(tval('(sAMAccountName=bob)', 'dn')).toEqual([])
    code(await admin.post('/api/samba/migration/import/apply', { sha256: sha }), 409, 'samba_import_stale')   // aperçu consommé
  })
  it('rejeu après une modification de la source : seul l\'écart est appliqué', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    ldapmodify('dn: CN=alice Test,CN=Users,DC=lab,DC=test\nchangetype: modify\nreplace: title\ntitle: Cheffe comptable\n')
    const r = await admin.post('/api/samba/migration/import/preview', { password: READPW })
    expect(r.status, r.text).toBe(200)
    rootRun()
    const res = (await mig()).import.result
    expect(res.counts.create ?? {}).toEqual({})
    expect(res.counts.update).toEqual({ user: 1 })
    expect((await admin.post('/api/samba/migration/import/apply', { sha256: r.json.plan.sha256 })).status).toBe(200)
    rootRun()
    expect(tval('(sAMAccountName=alice)', 'title')).toEqual(['Cheffe comptable'])
    expect(tval('(sAMAccountName=alice)', 'userAccountControl')).toEqual(['514'])
  })
  it('comptes désactivés dans la source repris sur demande', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    const r = await admin.post('/api/samba/migration/import/preview', { password: READPW, includeDisabled: true })
    expect(r.status, r.text).toBe(200)
    expect(r.json.plan.stats.usersDisabledInSource).toBe(1)
    rootRun()
    expect((await mig()).import.result.counts.create).toEqual({ user: 1 })
  })
  it('mot de passe du compte de lecture jamais conservé ; actions auditées', async (ctx) => {
    if (!(lab && target)) return ctx.skip()
    const all = JSON.stringify(await rows('select * from settings')) + JSON.stringify(await rows('select * from audit_log')) + srvLog
      + readFileSync(join(GEN, 'samba-import-plan.json'), 'utf8') + readFileSync(join(RUN, 'samba-import.json'), 'utf8')
    expect(all).not.toContain(READPW)
    const acts = (await rows("select action from audit_log where action like 'samba_import_%'")).map((x: any) => x.action)
    expect(acts.filter((a: string) => a === 'samba_import_preview').length).toBeGreaterThanOrEqual(3)
    expect(acts).toContain('samba_import_apply')
  })
  it('codes d\'erreur traduits', async () => {
    for (const lang of ['fr', 'en']) {
      const msgs = readFileSync(join(__dirname, `../app/i18n/${lang}.ts`), 'utf8')
      for (const c of ['samba_import_stale', 'samba_import_too_large', 'samba_not_provisioned', 'samba_migration_service_bind']) expect(msgs, `${lang} ${c}`).toContain(`"err.${c}"`)
    }
  })
})
