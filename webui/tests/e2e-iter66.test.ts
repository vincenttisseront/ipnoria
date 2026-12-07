// Bout en bout (serveur CONSTRUIT, PostgreSQL réel, VRAI Samba AD en LDAPS) : B1 — rapport de compatibilité de l'AD source avant migration.
// Droits, validation de la source (LDAPS seulement), certificat vérifié (sans l'autorité : refus), mauvais mot de passe, aucun mot de passe
// conservé (base, audit, journal), compteurs lus pour de vrai (niveaux, schéma, contrôleurs, rôles, utilisateurs dont comptes système,
// ordinateurs par système, GPO, groupes imbriqués, comptes de service), chemin proposé et constats, vagues de bascule, AUCUNE écriture dans la
// source (uSN le plus haut inchangé). L'AD est fabriqué par tests/samba-lab.sh ; sans ses prérequis (root, samba, ldap-utils, hôte dc1.lab.test),
// la partie « vrai AD » est ignorée.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const PORT = 3496, BASE = `http://127.0.0.1:${PORT}`
const DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const ROOT = resolve(__dirname, '../..'), TMP = mkdtempSync(join(tmpdir(), 'ddi-e66-')), LAB = join(TMP, 'lab')
const ADM = 'administrator@lab.test', ADMPW = 'Passw0rd-Lab-1!', READER = 'svc-radius@lab.test', READPW = 'Passw0rd-svc-radius-1!'
let srv: ChildProcess, db: pg.Client, srvLog = '', lab = false, CA = ''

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
const st = (...a: string[]) => spawnSync(PY, [spawnSync('sh', ['-c', 'command -v samba-tool'], { encoding: 'utf8' }).stdout.trim(), ...a, `--configfile=${join(LAB, 'etc/smb.conf')}`], { encoding: 'utf8' })
const ldapmodify = (ldif: string) => spawnSync('ldapmodify', ['-H', 'ldaps://dc1.lab.test', '-D', ADM, '-w', ADMPW], { input: ldif, encoding: 'utf8', env: { ...process.env, LDAPTLS_CACERT: join(LAB, 'private/tls/ca.pem') } })
/** uSN le plus haut de l'annuaire : le rapport ne doit rien écrire. */
const changedSince = (usn: string) => spawnSync('ldapsearch', ['-H', 'ldaps://dc1.lab.test', '-x', '-D', ADM, '-w', ADMPW, '-b', 'DC=lab,DC=test', `(uSNChanged>=${Number(usn) + 1})`, 'dn'], { encoding: 'utf8', env: { ...process.env, LDAPTLS_CACERT: join(LAB, 'private/tls/ca.pem') } }).stdout.split('\n').filter((l) => l.startsWith('dn: ')).map((l) => l.slice(4))
const highestUsn = () => spawnSync('ldapsearch', ['-H', 'ldaps://dc1.lab.test', '-x', '-D', ADM, '-w', ADMPW, '-b', '', '-s', 'base', 'highestCommittedUSN'], { encoding: 'utf8', env: { ...process.env, LDAPTLS_CACERT: join(LAB, 'private/tls/ca.pem') } }).stdout.match(/highestCommittedUSN: (\d+)/)?.[1]

beforeAll(async () => {
  const l = spawnSync('bash', [join(ROOT, 'tests/samba-lab.sh'), 'start', LAB], { encoding: 'utf8', timeout: 150000 })
  lab = l.status === 0; if (!lab) console.warn(`[e2e-iter66] AD réel ignoré (${l.status}) : ${(l.stderr || l.stdout).trim().split('\n').pop()}`)
  if (lab) {
    CA = readFileSync(join(LAB, 'private/tls/ca.pem'), 'utf8')
    // de quoi déclencher les constats : une GPO, des systèmes variés, un serveur membre, un compte de service
    // objet GPO écrit en LDAP : « samba-tool gpo create » cherche le contrôleur par le résolveur du système, qui ne connaît pas lab.test
    // (le rapport compte les objets GPO de l'annuaire ; le dossier SYSVOL n'entre pas en jeu)
    const gpo = '{0B5E2F4A-1C3D-4E5F-8A9B-0C1D2E3F4A5B}'
    ldapmodify(`dn: CN=${gpo},CN=Policies,CN=System,DC=lab,DC=test\nchangetype: add\nobjectClass: groupPolicyContainer\ndisplayName: Postes - test\nflags: 0\nversionNumber: 0\ngPCFunctionalityVersion: 2\ngPCFileSysPath: \\\\lab.test\\SysVol\\lab.test\\Policies\\${gpo}\n`)
    for (const n of ['SRV01', 'LNX01']) st('computer', 'create', n)
    st('spn', 'add', 'HTTP/app.lab.test', 'svc-radius')
    // états explicites (samba-tool ne crée pas toujours un compte d'ordinateur actif) : deux postes Windows actifs, un serveur et une
    // machine Linux désactivés — ces deux-là ne doivent retirer aucun poste du calcul des vagues
    ldapmodify(['PC001:Windows 11 Pro:4096', 'PC002:Windows 11 Entreprise:4096', 'SRV01:Windows Server 2022 Standard:4098', 'LNX01:Ubuntu:4098'].map((x) => { const [n, os, uac] = x.split(':'); return `dn: CN=${n},CN=Computers,DC=lab,DC=test\nchangetype: modify\nreplace: operatingSystem\noperatingSystem: ${os}\n-\nreplace: userAccountControl\nuserAccountControl: ${uac}\n` }).join('\n'))
  }
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: TMP } })
  srv.stdout!.on('data', (d) => { srvLog += d }); srv.stderr!.on('data', (d) => { srvLog += d })
  await until(async () => (await fetch(BASE + '/api/health')).status === 200)
  const su = await anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })
  expect(su.status, `setup : ${su.text}\n${srvLog.slice(-1500)}`).toBe(200)
  expect((await admin.login('admin', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'lect', role: 'viewer', password: PW })).status).toBe(200)
  expect((await viewer.login('lect', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'oper', role: 'operator', password: PW })).status).toBe(200)
  expect((await oper.login('oper', PW)).status).toBe(200)
}, 240000)
afterAll(async () => { srv?.kill('SIGTERM'); spawnSync('bash', [join(ROOT, 'tests/samba-lab.sh'), 'stop', LAB]); await db?.end(); rmSync(TMP, { recursive: true, force: true }) })

describe('droits et validation', () => {
  it('réservé à l\'administrateur', async () => {
    code(await anon.get('/api/samba/migration'), 401, 'unauthenticated')
    for (const c of [viewer, oper]) { code(await c.get('/api/samba/migration'), 403, 'forbidden'); code(await c.post('/api/samba/migration/report', { password: 'x' }), 403, 'forbidden') }
    expect((await admin.get('/api/samba/migration')).json).toMatchObject({ source: null, report: null, running: false })
  })
  it('source : LDAPS seulement, certificat d\'autorité valide, champs connus', async () => {
    for (const bad of [{ urls: ['ldap://dc1.lab.test'] }, { urls: [] }, { urls: ['ldaps://dc1/x'] }, { bindDn: 'a\nb' }, { caPem: 'pas un certificat' }, { evil: 1 }])
      code(await admin.put('/api/samba/migration/source', { urls: ['ldaps://dc1.lab.test'], bindDn: READER, ...bad }), 400, 'validation')
    code(await admin.post('/api/samba/migration/report', { password: READPW }), 409, 'samba_migration_no_source')
  })
})

describe.skipIf(false)('rapport contre un vrai Samba AD', () => {
  it('sans l\'autorité de l\'AD : refus (certificat non vérifié), rien n\'est enregistré', async () => {
    if (!lab) return
    expect((await admin.put('/api/samba/migration/source', { urls: ['ldaps://dc1.lab.test'], bindDn: READER })).status).toBe(200)
    code(await admin.post('/api/samba/migration/report', { password: READPW }), 502, 'samba_migration_tls')
    expect((await admin.get('/api/samba/migration')).json.report).toBeNull()
  })
  it('mauvais mot de passe : refus', async () => {
    if (!lab) return
    expect((await admin.put('/api/samba/migration/source', { urls: ['ldaps://dc1.lab.test'], bindDn: READER, caPem: CA })).status).toBe(200)
    code(await admin.post('/api/samba/migration/report', { password: 'mauvais-' + READPW }), 502, 'samba_migration_service_bind')
  })
  it('rapport réel, compte de lecture ordinaire, aucune écriture dans la source', async () => {
    if (!lab) return
    const before = highestUsn()
    const r = await admin.post('/api/samba/migration/report', { password: READPW })
    expect(r.status, r.text).toBe(200)
    // aucune écriture d'Ipnoria ; seul l'annuaire peut noter la connexion du compte de lecture (lastLogonTimestamp, au plus une fois tous les 14 jours environ)
    expect(changedSince(before!).filter((dn) => dn !== 'CN=svc-radius Test,CN=Users,DC=lab,DC=test')).toEqual([])
    const raw = r.json.raw, a = r.json.assessment
    expect(raw.source).toBe('samba')
    expect(raw.rootDse.defaultNamingContext).toBe('DC=lab,DC=test')
    expect(raw.rootDse.domainLevel).toBeGreaterThanOrEqual(2)
    expect(raw.schemaVersion).toBeGreaterThanOrEqual(47)
    expect(raw.dcs.map((d: any) => d.name)).toEqual(['DC1'])
    expect(raw.fsmo.pdc).toBe('DC1'); expect(raw.fsmo.schema).toBe('DC1')
    expect(raw.users.total).toBeGreaterThanOrEqual(8)          // alice, bob, carol, dave, svc-radius + Administrator, Guest, krbtgt
    expect(raw.users.system).toBeGreaterThanOrEqual(3)
    expect(raw.users.disabled).toBeGreaterThanOrEqual(2)       // bob, Guest (krbtgt aussi)
    expect(raw.users.withSpn).toBeGreaterThanOrEqual(1)
    expect(raw.computers.windowsClients).toBe(2); expect(raw.computers.windowsServers).toBe(1); expect(raw.computers.other).toBe(1)
    expect(raw.computers.byOs['Windows 11 Pro']).toBe(1); expect(raw.computers.byOs.Ubuntu).toBe(1)
    expect(raw.gpos).toBe(3)                                   // les deux stratégies par défaut + celle du banc
    expect(raw.groups.maxDepth).toBeGreaterThanOrEqual(3)      // grp-tout-acces → grp-wifi → grp-wifi-it
    expect(raw.trusts).toEqual([]); expect(raw.exchangeSchema).toBeNull()
    expect(raw.dnsZones).toBeGreaterThanOrEqual(2)             // lab.test et _msdcs.lab.test
    expect(a.path).toBe('join')                                // source Samba : jonction
    const codes = a.findings.map((f: any) => f.code)
    for (const c of ['source_samba', 'service_accounts', 'member_servers', 'non_windows', 'dcs']) expect(codes).toContain(c)
    expect(codes).not.toContain('exchange')
    expect(a.waves).toEqual({ clients: 2, pilot: 2, waves: 1, perWave: 10 })
  })
  it('aucun mot de passe conservé (base, audit, journal) ; rapport relu', async () => {
    if (!lab) return
    const all = JSON.stringify(await rows('select * from settings')) + JSON.stringify(await rows('select * from audit_log')) + srvLog
    expect(all).not.toContain(READPW)
    const g = (await admin.get('/api/samba/migration')).json
    expect(g.report.assessment.path).toBe('join'); expect(g.source.bindDn).toBe(READER); expect(JSON.stringify(g)).not.toContain(READPW)
    expect((await rows("select detail from audit_log where action = 'samba_migration_report' order by id desc limit 1"))[0].detail).toMatchObject({ ok: true, path: 'join' })
  })
  it('codes d\'erreur traduits', async () => {
    const fr = (await import('../app/i18n/fr')).default as Record<string, string>, en = (await import('../app/i18n/en')).default as Record<string, string>
    for (const c of ['samba_migration_no_source', 'samba_migration_tls', 'samba_migration_service_bind', 'samba_migration_unreachable', 'samba_migration_timeout', 'samba_migration_failed']) {
      expect(fr[`err.${c}`], c).toBeTruthy(); expect(en[`err.${c}`], c).toBeTruthy()
    }
  })
})
