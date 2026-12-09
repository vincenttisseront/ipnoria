// Banc commun des essais de bout en bout de la migration Samba (e2e-iter67 à 69) : serveur CONSTRUIT, PostgreSQL réel, VRAI Samba AD source
// (tests/samba-lab.sh, domaine lab.test), VRAI domaine cible provisionné sans démon (root y écrit dans la base locale) et VRAI script root
// lancé à la demande, comme l'unité .path le ferait. Sans les prérequis de samba-lab.sh, `ready()` est faux et les essais réels sont ignorés.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import pg from 'pg'
import { expect } from 'vitest'

export const DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
export const ROOT = resolve(__dirname, '../../..')
export const ADM = 'administrator@lab.test', ADMPW = 'Passw0rd-Lab-1!', READER = 'svc-radius@lab.test', READPW = 'Passw0rd-svc-radius-1!'
export const PY = ['/usr/bin/python3.12', '/usr/bin/python3'].find((p) => spawnSync(p, ['-c', 'import ldb'], { encoding: 'utf8' }).status === 0) ?? 'python3'
// commandes lancées par leur chemin absolu (jamais par PATH)
const bin = (n: string) => ['/usr/bin', '/usr/sbin', '/bin', '/sbin'].map((d) => join(d, n)).find((f) => existsSync(f)) ?? join('/usr/bin', n)
export const SAMBA_TOOL = bin('samba-tool')
const BASH = bin('bash'), LDAPMODIFY = bin('ldapmodify'), LDAPSEARCH = bin('ldapsearch'), LDBSEARCH = bin('ldbsearch')

export class Client {
  cookie = ''; csrf = ''
  constructor(private base: string) {}
  async req(method: string, path: string, body?: unknown) {
    const headers: Record<string, string> = { cookie: this.cookie }
    if (body !== undefined) headers['content-type'] = 'application/json'
    if (method !== 'GET' && this.csrf) headers['x-csrf-token'] = this.csrf
    const r = await fetch(this.base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' })
    for (const c of r.headers.getSetCookie?.() ?? []) { const kv = c.split(';')[0]!; if (kv.startsWith('ddi_session=')) this.cookie = kv }
    const text = await r.text(); let json: any = null; try { json = JSON.parse(text) } catch { /* HTML */ }
    return { status: r.status, json, text, headers: r.headers }
  }
  get = (p: string) => this.req('GET', p); post = (p: string, b: unknown = {}) => this.req('POST', p, b); put = (p: string, b: unknown) => this.req('PUT', p, b); delete = (p: string) => this.req('DELETE', p)
  async login(u: string, p: string) { const r = await this.post('/api/auth/login', { username: u, password: p }); if (r.status === 200) this.csrf = r.json.csrf; return r }
}
export const code = (r: { status: number; json: any; text?: string }, status: number, c: string) => expect([r.status, r.json?.data?.code], r.text).toEqual([status, c])
export const until = async (fn: () => Promise<boolean>, ms = 30000) => {
  const t = Date.now()
  while (Date.now() - t < ms) { try { if (await fn()) return } catch { /* pas encore */ } await new Promise((r) => setTimeout(r, 300)) }
  throw new Error('délai dépassé')
}

export interface BenchOptions {
  port: number; name: string
  /** préparation de la source (après son démarrage, avant le domaine cible) */
  prepare?: (b: SambaBench) => void
  /** variables d'environnement supplémentaires du serveur construit */
  env?: (b: SambaBench) => Record<string, string>
}

export class SambaBench {
  readonly base: string; readonly TMP: string; readonly LAB: string; readonly GEN: string; readonly RUN: string; readonly STATE: string; readonly SDIR: string; readonly TDB: string
  readonly admin: Client; readonly viewer: Client; readonly anon: Client; readonly oper: Client
  lab = false; target = false; CA = ''
  db!: pg.Client
  private srv: ChildProcess | null = null
  private srvLog = ''
  constructor(private o: BenchOptions) {
    this.base = `http://127.0.0.1:${o.port}`
    this.TMP = mkdtempSync(join(tmpdir(), `ddi-${o.name}-`)); this.LAB = join(this.TMP, 'lab')
    this.GEN = join(this.TMP, 'gen'); this.RUN = join(this.TMP, 'run'); this.STATE = join(this.TMP, 'state'); this.SDIR = join(this.STATE, 'samba'); this.TDB = join(this.SDIR, 'private/sam.ldb')
    ;[this.admin, this.viewer, this.anon, this.oper] = [0, 1, 2, 3].map(() => new Client(this.base)) as [Client, Client, Client, Client]
  }
  ready = () => this.lab && this.target
  log = () => this.srvLog
  rows = async (q: string, p: unknown[] = []) => (await this.db.query(q, p)).rows
  get tls() { return { ...process.env, LDAPTLS_CACERT: join(this.LAB, 'private/tls/ca.pem') } }
  /** samba-tool sur la source */
  st = (...a: string[]) => spawnSync(PY, [SAMBA_TOOL, ...a, `--configfile=${join(this.LAB, 'etc/smb.conf')}`], { encoding: 'utf8' })
  ldapmodify = (ldif: string) => spawnSync(LDAPMODIFY, ['-H', 'ldaps://dc1.lab.test', '-D', ADM, '-w', ADMPW], { input: ldif, encoding: 'utf8', env: this.tls })
  ldapsearch = (...a: string[]) => spawnSync(LDAPSEARCH, ['-H', 'ldaps://dc1.lab.test', '-x', '-D', ADM, '-w', ADMPW, ...a], { encoding: 'utf8', env: this.tls }).stdout
  /** Objets de la source modifiés depuis cet uSN (DN). */
  changedSince = (usn: string) => this.ldapsearch('-b', 'DC=lab,DC=test', `(uSNChanged>=${Number(usn) + 1})`, 'dn').split('\n').filter((l) => l.startsWith('dn: ')).map((l) => l.slice(4))
  highestUsn = () => this.ldapsearch('-b', '', '-s', 'base', 'highestCommittedUSN').match(/highestCommittedUSN: (\d+)/)?.[1]
  /** Valeurs d'un attribut dans le domaine cible (base locale, comme root). */
  tval = (filter: string, attr: string): string[] => {
    const out = spawnSync(LDBSEARCH, ['-H', this.TDB, filter, attr], { encoding: 'utf8' }).stdout.replace(/\n /g, '')
    return out.split('\n').filter((l) => l.startsWith(`${attr}:`)).map((l) => (l.startsWith(`${attr}:: `) ? Buffer.from(l.slice(attr.length + 3), 'base64').toString() : l.slice(attr.length + 2)))
  }
  /** Le hachage NT stocké par le domaine cible correspond-il à ce mot de passe ? */
  ntMatches = (sam: string, pw: string) => spawnSync(PY, ['-c', `
import ldb, sys
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.crypto import md4_hash_blob
lp = LoadParm(); lp.load(sys.argv[1])
db = SamDB(url=sys.argv[2], session_info=system_session(), lp=lp)
r = db.search(base=db.domain_dn(), scope=ldb.SCOPE_SUBTREE, expression='(sAMAccountName=%s)' % ldb.binary_encode(sys.argv[3]), attrs=['unicodePwd'])
print('yes' if len(r) and md4_hash_blob(sys.argv[4].encode('utf-16-le')) == bytes(r[0]['unicodePwd'][0]) else 'no')`, join(this.SDIR, 'etc/smb.conf'), this.TDB, sam, pw], { encoding: 'utf8' }).stdout.trim()
  get rootEnv() {
    const T = this.TMP
    return { ...process.env, DDI_LIBDIR: join(ROOT, 'src/rootfs/usr/local/lib/ddibuntu'), DDI_GENERATED_DIR: this.GEN, DDI_RUN_DIR: this.RUN, DDI_STATE_DIR: this.STATE,
      DDI_SAMBA_RUNDIR: join(T, 'srun'), DDI_SAMBA_LOGDIR: join(T, 'slog'), DDI_SAMBA_SYSTEMCTL: join(T, 'bin/systemctl'), DDI_CHRONYD: '/nonexistent', DDI_CHRONY_CONFD: join(T, 'chrony'), DDI_FW_BIN: join(T, 'bin/fw'),
      DDI_SAMBA_BIND_OPTS: join(T, 'named.conf.options'), DDI_CLUSTER_CONF: join(T, 'cluster.conf'), DDI_SAMBA_LOCK: join(T, 'lock'), DDI_SAMBA_PYTHON: PY,
      DDI_CONF_FILE: join(T, 'ddibuntu.conf'), DDI_SAMBA_HELPER_ROOTS: T }
  }
  /** Root traite la demande déposée par la console (comme l'unité .path le ferait). */
  rootRun = (...a: string[]) => spawnSync(BASH, [join(ROOT, 'src/rootfs/usr/local/sbin/ddibuntu-samba'), ...(a.length ? a : ['request'])], { encoding: 'utf8', env: this.rootEnv, timeout: 300000 })
  /** Reprise complète depuis la source (aperçu puis application), comptes relus. */
  async importAll(includeDisabled = false) {
    this.rootRun('status')
    expect((await this.admin.put('/api/samba/migration/source', { urls: ['ldaps://dc1.lab.test'], bindDn: READER, caPem: this.CA })).status).toBe(200)
    const p = await this.admin.post('/api/samba/migration/import/preview', { password: READPW, includeDisabled }); expect(p.status, p.text).toBe(200); this.rootRun()
    expect((await this.admin.post('/api/samba/migration/import/apply', { sha256: p.json.plan.sha256 })).status).toBe(200); this.rootRun()
    expect((await this.admin.post('/api/samba/migration/accounts/refresh', {})).status).toBe(200); this.rootRun()
  }

  async start() {
    const T = this.TMP
    for (const d of [this.GEN, this.RUN, this.STATE, join(T, 'bin'), join(T, 'srun'), join(T, 'slog')]) mkdirSync(d, { recursive: true })
    writeFileSync(join(T, 'bin/systemctl'), '#!/bin/bash\nexit 1\n', { mode: 0o755 }); writeFileSync(join(T, 'bin/fw'), '#!/bin/bash\nexit 0\n', { mode: 0o755 })
    const l = spawnSync(BASH, [join(ROOT, 'tests/samba-lab.sh'), 'start', this.LAB], { encoding: 'utf8', timeout: 150000 })
    this.lab = l.status === 0
    if (!this.lab) console.warn(`[${this.o.name}] AD réel ignoré (${l.status}) : ${(l.stderr || l.stdout).trim().split('\n').pop()}`)
    if (this.lab) {
      this.CA = readFileSync(join(this.LAB, 'private/tls/ca.pem'), 'utf8')
      this.o.prepare?.(this)
      // domaine cible réel, sans démon : root écrit dans la base locale
      const p = spawnSync(SAMBA_TOOL, ['domain', 'provision', `--targetdir=${this.SDIR}`, '--realm=new.example.test', '--domain=NEWDOM', '--server-role=dc', '--dns-backend=SAMBA_INTERNAL',
        '--adminpass=Kx7-Target-Passw0rd-9!', '--function-level=2016', '--option=ad dc functional level = 2016'], { encoding: 'utf8', timeout: 180000 })
      this.target = p.status === 0 && existsSync(this.TDB)
      if (!this.target) console.warn(`[${this.o.name}] domaine cible non créé : ${(p.stderr || p.stdout).trim().split('\n').pop()}`)
      else writeFileSync(join(this.SDIR, 'etc/ipnoria-samba.json'), JSON.stringify({ realm: 'new.example.test', netbios: 'NEWDOM', dc: 'dc1', address: '10.77.9.50', nets: [], level: '2016' }))   // NOSONAR : adresse de banc
    }
    this.db = new pg.Client({ connectionString: DBURL }); await this.db.connect()
    await this.db.query('drop schema public cascade; create schema public')
    const R = this.RUN
    this.srv = spawn(process.execPath, ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(this.o.port), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false',
      DDI_DATABASE_URL: DBURL, DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: this.GEN,
      DDI_SAMBA_STATUS: join(R, 'samba-status.json'), DDI_SAMBA_RESULT: join(R, 'samba-result.json'), DDI_SAMBA_IMPORT_RESULT: join(R, 'samba-import.json'),
      DDI_SAMBA_ACCOUNTS: join(R, 'samba-accounts.json'), DDI_SAMBA_COMPUTERS: join(R, 'samba-computers.json'), ...(this.o.env?.(this) ?? {}) } })
    this.srv.stdout!.on('data', (d) => { this.srvLog += d }); this.srv.stderr!.on('data', (d) => { this.srvLog += d })
    await until(async () => (await fetch(this.base + '/api/health')).status === 200)
    const su = await this.anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })
    expect(su.status, `setup : ${su.text}\n${this.srvLog.slice(-1500)}`).toBe(200)
    expect((await this.admin.login('admin', PW)).status).toBe(200)
    for (const [cl, u, role] of [[this.viewer, 'lect', 'viewer'], [this.oper, 'oper', 'operator']] as const) {
      expect((await this.admin.post('/api/users', { username: u, role, password: PW })).status).toBe(200)
      expect((await cl.login(u, PW)).status).toBe(200)
    }
  }
  async stop() {
    this.srv?.kill('SIGTERM')
    spawnSync(BASH, [join(ROOT, 'tests/samba-lab.sh'), 'stop', this.LAB])
    await this.db?.end()
    rmSync(this.TMP, { recursive: true, force: true })
  }
}
