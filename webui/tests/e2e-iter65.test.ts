// Bout en bout (serveur CONSTRUIT, PostgreSQL réel) : B2.0 — contrôleur de domaine Samba AD hébergé. Droits (administrateur seulement),
// validation de la réservation, exclusion de l'adresse dans le rendu de named.conf.options et configuration « à déployer », création refusée
// tant que la réservation n'est pas déployée, mot de passe généré rendu une seule fois (no-store) et déposé en 0600 pour root, mot de passe
// saisi jamais renvoyé, absence du mot de passe dans l'audit, la base et le journal du serveur, refus quand une demande attend, quand un
// domaine existe, sur l'arbitre et depuis un autre nœud, réseaux, désinstallation confirmée, état hostile assaini, codes traduits.
// Le comportement de root (provisionnement réel, BIND, pare-feu) est vérifié par tests/b47-samba-live.sh.
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { Client, code, until } from './helpers/samba-bench'

const PORT = 3495, BASE = `http://127.0.0.1:${PORT}`
const DBURL = 'postgresql://ddi:ddi-test-pw@127.0.0.1:5432/ddibuntu_test'
const SETUP_TOKEN = 'jeton-de-test-0123456789abcdef', PW = 'Correct-Horse-Battery-9'
const TMP = mkdtempSync(join(tmpdir(), 'ddi-e65-')), GEN = join(TMP, 'gen'), REQ = join(GEN, '.samba-request'), IN = join(GEN, 'samba-in')
const STATUS = join(TMP, 'ss.json'), RESULT = join(TMP, 'sr.json'), CLUSTER = join(TMP, 'cluster-status.json')
let srv: ChildProcess, db: pg.Client, srvLog = ''

const admin = new Client(BASE), viewer = new Client(BASE), anon = new Client(BASE), oper = new Client(BASE)
const rows = async (q: string, p: unknown[] = []) => (await db.query(q, p)).rows
const RES = { realm: 'corp.example.test', netbios: 'CORP', dc: 'dc1', address: '10.77.5.50', nets: ['10.77.5.0/24'], level: '2016' }
const rootDone = () => { rmSync(REQ, { force: true }); rmSync(IN, { recursive: true, force: true }) }
const setStatus = (o: Record<string, unknown> = {}) => writeFileSync(STATUS, JSON.stringify({ at: 1700000000, installed: true, version: '2:4.19.5+dfsg-4ubuntu9.9', cveFixed: true, cveMin: '2:4.19.5+dfsg-4ubuntu9.7', provisioned: false,
  domain: null, directory: null, active: false, enabled: false, addressUp: false, bindExcluded: null, listening: { ldap: false, ldaps: false, kerberos: false, dns: false }, removed: 0, node: 'standalone', ...o }))
const provisioned = (o: Record<string, unknown> = {}) => setStatus({ provisioned: true, active: true, domain: { ...RES, iface: 'eth0', at: 1 }, ...o })
/** « Déploiement » simulé : root a appliqué la génération courante (le vrai déploiement exige BIND et Kea, couverts ailleurs). */
const markDeployed = async () => { await db.query("insert into deployments (ok, files, generation) values (true, '{}', (select generation from config_generation where id = 1))") }
const passwordSeen = async (pw: string) => {
  const audit = JSON.stringify(await rows('select * from audit_log'))
  const settings = JSON.stringify(await rows('select * from settings'))
  return audit.includes(pw) || settings.includes(pw) || srvLog.includes(pw)
}

beforeAll(async () => {
  mkdirSync(GEN, { recursive: true })
  db = new pg.Client({ connectionString: DBURL }); await db.connect()
  await db.query('drop schema public cascade; create schema public')
  srv = spawn('node', ['.output/server/index.mjs'], { env: { ...process.env, NODE_ENV: 'production', PORT: String(PORT), NITRO_HOST: '127.0.0.1', DDI_TEST_MODE: '1', DDI_COOKIE_SECURE: 'false', DDI_DATABASE_URL: DBURL,
    DDI_SECRET_KEY: 'cle-secrete-de-test-0123456789abcdefghij', DDI_SETUP_TOKEN: SETUP_TOKEN, DDI_PBKDF2_ITERATIONS: '2000', DDI_GENERATED_DIR: GEN, DDI_SAMBA_STATUS: STATUS, DDI_SAMBA_RESULT: RESULT, DDI_CLUSTER_STATUS: CLUSTER, DDI_SAMBA_SYSVOL_RESULT: join(TMP, 'sv.json'), DDI_SAMBA_SYSVOL_AUTO: join(TMP, 'sva.json') } })
  srv.stdout!.on('data', (d) => { srvLog += d }); srv.stderr!.on('data', (d) => { srvLog += d })
  await until(async () => (await fetch(BASE + '/api/health')).status === 200)
  const su = await anon.post('/api/setup/admin', { token: SETUP_TOKEN, username: 'admin', password: PW })
  expect(su.status, `setup : ${su.text}\n${srvLog.slice(-1500)}`).toBe(200)
  expect((await admin.login('admin', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'lect', role: 'viewer', password: PW })).status).toBe(200)
  expect((await viewer.login('lect', PW)).status).toBe(200)
  expect((await admin.post('/api/users', { username: 'oper', role: 'operator', password: PW })).status).toBe(200)
  expect((await oper.login('oper', PW)).status).toBe(200)
}, 300000)
afterAll(async () => { srv?.kill('SIGTERM'); await db?.end(); rmSync(TMP, { recursive: true, force: true }) })

describe('droits', () => {
  it('le contrôleur de domaine est réservé à l\'administrateur', async () => {
    code(await anon.get('/api/samba'), 401, 'unauthenticated')
    for (const c of [viewer, oper]) {
      code(await c.get('/api/samba'), 403, 'forbidden')
      code(await c.put('/api/samba/settings', RES), 403, 'forbidden')
      code(await c.post('/api/samba/provision', {}), 403, 'forbidden')
      code(await c.post('/api/samba/stop', {}), 403, 'forbidden')
    }
    const r = (await admin.get('/api/samba')).json
    expect(r).toMatchObject({ settings: null, status: null, result: null, requestPending: false, otherNode: false, witness: false })
  })
})

describe('réservation', () => {
  it('refuse les valeurs invalides et le mot de passe', async () => {
    for (const bad of [{ realm: 'corp' }, { netbios: 'DOMAIN' }, { dc: 'corp' }, { address: '127.0.0.1' }, { address: '10.77.5.50; id' }, { nets: ['0.0.0.0/0'] }, { nets: [] }, { level: '2008_R2' }, { extra: 1 }])
      code(await admin.put('/api/samba/settings', { ...RES, ...bad }), 400, 'validation')
    code(await admin.put('/api/samba/settings', { ...RES, password: 'Lab-Ctrl-Passw0rd-7!' }), 400, 'samba_password_not_here')
    expect(await rows("select * from settings where key = 'samba'")).toEqual([])
  })
  it('B4 : une zone homonyme gérée dans Ipnoria fait refuser la réservation', async () => {
    const z = await admin.post('/api/dns/zones', { name: 'corp.example.test', type: 'primary' })
    expect(z.status, z.text).toBe(200)
    code(await admin.put('/api/samba/settings', { ...RES, realm: 'Corp.Example.Test', netbios: 'corp', dc: 'DC1' }), 409, 'samba_realm_zone_exists')
    expect((await admin.delete(`/api/dns/zones/${z.json.id}`)).status).toBe(200)
  })
  it('enregistre la réservation, rend la configuration DNS « à déployer » et exclut l\'adresse de listen-on', async () => {
    const before = Number((await rows('select generation from config_generation'))[0].generation)
    const r = await admin.put('/api/samba/settings', { ...RES, realm: 'Corp.Example.Test', netbios: 'corp', dc: 'DC1' })
    expect(r.status, r.text).toBe(200)
    expect(r.json).toMatchObject({ realm: 'corp.example.test', netbios: 'CORP', dc: 'dc1', address: '10.77.5.50', nets: ['10.77.5.0/24'] })
    expect(Number((await rows('select generation from config_generation'))[0].generation)).toBeGreaterThan(before)
    const opts = (await admin.get('/api/system/render')).json.files.find((f: any) => f.path === 'named.conf.options')
    expect(opts.content).toContain('listen-on { !10.77.5.50; any; };')
    // B4 : la zone du domaine est renvoyée vers le contrôleur réservé ; exception DNSSEC pour ce seul domaine
    expect(opts.content).toContain('validate-except { "corp.example.test"; };')
    const zf = (await admin.get('/api/system/render')).json.files.find((f: any) => f.path === 'named.conf.zones')
    expect(zf.content).toContain('zone "corp.example.test" { type forward; forward only; forwarders { 10.77.5.50; }; };')
    const g = (await admin.get('/api/samba')).json
    expect(g.dns.forward).toEqual({ realm: 'corp.example.test', forwarders: ['10.77.5.50'], conflict: false, ownForward: false, existing: false })
    expect(g.dns.reservationDeployed).toBe(false)
    expect((await rows("select action, detail from audit_log where action = 'samba_reserve'"))[0].detail).toMatchObject({ realm: 'corp.example.test', address: '10.77.5.50' })
  })
})

describe('création du domaine', () => {
  it('refusée tant que la réservation n\'est pas déployée', async () => {
    code(await admin.post('/api/samba/provision', {}), 409, 'samba_dns_not_deployed')
    expect(existsSync(REQ)).toBe(false)
  })
  it('refuse un mot de passe faible, sans rien déposer', async () => {
    await markDeployed()
    expect((await admin.get('/api/samba')).json.dns.reservationDeployed).toBe(true)
    for (const pw of ['Court-1!', 'toutminuscule-sans-chiffre', 'Administrator-Passw0rd-1', 'Corp-Passw0rd-12345']) code(await admin.post('/api/samba/provision', { password: pw }), 400, 'validation')
    expect(existsSync(REQ)).toBe(false); expect(existsSync(IN)).toBe(false)
  })
  it('mot de passe généré : rendu une fois, sans cache, déposé en 0600 pour root et absent de l\'audit, de la base et du journal', async () => {
    const r = await admin.post('/api/samba/provision', {})
    expect(r.status, r.text).toBe(200)
    expect(r.headers.get('cache-control')).toBe('no-store')
    const pw: string = r.json.password
    expect(pw).toHaveLength(24); expect(r.json.user).toBe('Administrator')
    expect(JSON.parse(readFileSync(REQ, 'utf8'))).toEqual({ action: 'provision' })
    expect(readFileSync(join(IN, 'admin.pw'), 'utf8')).toBe(pw)
    expect(statSync(join(IN, 'admin.pw')).mode & 0o777).toBe(0o600)
    expect(JSON.parse(readFileSync(join(IN, 'provision.json'), 'utf8'))).toEqual(RES)
    expect((await rows("select detail from audit_log where action = 'samba_provision'"))[0].detail).toMatchObject({ generatedPassword: true, realm: 'corp.example.test' })
    expect(await passwordSeen(pw)).toBe(false)
    expect(JSON.stringify((await admin.get('/api/samba')).json)).not.toContain(pw)
  })
  it('une seconde demande attend la première', async () => {
    expect((await admin.get('/api/samba')).json.requestPending).toBe(true)
    code(await admin.post('/api/samba/provision', {}), 409, 'samba_busy')
    code(await admin.post('/api/samba/stop', {}), 409, 'samba_busy')
  })
  it('mot de passe saisi : jamais renvoyé', async () => {
    rootDone()
    const r = await admin.post('/api/samba/provision', { password: 'Lab-Ctrl-Passw0rd-7!' })
    expect(r.status, r.text).toBe(200); expect(r.json.password).toBeNull()
    expect(readFileSync(join(IN, 'admin.pw'), 'utf8')).toBe('Lab-Ctrl-Passw0rd-7!')
    expect(await passwordSeen('Lab-Ctrl-Passw0rd-7!')).toBe(false)
    rootDone()
  })
  it('un domaine existe : création et changement de réservation refusés', async () => {
    provisioned()
    writeFileSync(RESULT, JSON.stringify({ at: 1700000001, action: 'provision', ok: true, message: 'Domaine corp.example.test créé' }))
    const g = (await admin.get('/api/samba')).json
    expect(g.status.provisioned).toBe(true); expect(g.result).toMatchObject({ ok: true, action: 'provision' })
    code(await admin.post('/api/samba/provision', {}), 409, 'samba_provisioned')
    code(await admin.put('/api/samba/settings', RES), 409, 'samba_provisioned')
    code(await admin.delete('/api/samba/settings'), 409, 'samba_provisioned')
  })
})

describe('exploitation', () => {
  it('démarrer, arrêter, relire l\'état : demandes déposées', async () => {
    for (const a of ['start', 'stop', 'refresh']) {
      expect((await admin.post(`/api/samba/${a}`, {})).status).toBe(200)
      expect(JSON.parse(readFileSync(REQ, 'utf8'))).toEqual({ action: a === 'refresh' ? 'status' : a })
      expect(existsSync(IN)).toBe(false)
      rootDone()
    }
  })
  it('réseaux : validés, enregistrés et transmis à root', async () => {
    code(await admin.put('/api/samba/nets', { nets: ['10.0.0.0/4'] }), 400, 'validation')
    const r = await admin.put('/api/samba/nets', { nets: ['10.30.0.7/24', '10.30.0.0/24'] })
    expect(r.json).toEqual({ ok: true, nets: ['10.30.0.0/24'] })
    expect(JSON.parse(readFileSync(join(IN, 'nets.json'), 'utf8'))).toEqual({ nets: ['10.30.0.0/24'] })
    expect((await rows("select value from settings where key = 'samba'"))[0].value.nets).toEqual(['10.30.0.0/24'])
    rootDone()
  })
  it('désinstallation : confirmée par le nom du domaine', async () => {
    code(await admin.post('/api/samba/uninstall', { realm: 'autre.example.test' }), 400, 'samba_confirm_mismatch')
    expect(existsSync(REQ)).toBe(false)
    expect((await admin.post('/api/samba/uninstall', { realm: 'CORP.example.test.' })).status).toBe(200)
    expect(JSON.parse(readFileSync(join(IN, 'confirm.json'), 'utf8'))).toEqual({ realm: 'corp.example.test' })
    rootDone()
  })
  it('après la désinstallation, la réservation se libère et l\'exclusion disparaît du rendu', async () => {
    setStatus()
    code(await admin.post('/api/samba/start', {}), 409, 'samba_not_provisioned')
    expect((await admin.delete('/api/samba/settings')).status).toBe(200)
    const opts = (await admin.get('/api/system/render')).json.files.find((f: any) => f.path === 'named.conf.options')
    expect(opts.content).toContain('listen-on { any; };')
    code(await admin.post('/api/samba/provision', {}), 409, 'samba_not_reserved')
  })
})

describe('cluster', () => {
  const cl = (o: Record<string, unknown>) => writeFileSync(CLUSTER, JSON.stringify({ cluster: 'lab', node: 'n1', role: 'data', local_role: 'leader', at: Math.floor(Date.now() / 1000), bind: 'primary', etcd: { healthy: true, members: 3 },
    peers: [{ name: 'n1', ip: '10.9.0.1', role: 'data' }, { name: 'n2', ip: '10.9.0.2', role: 'data' }, { name: 'n3', ip: '10.9.0.3', role: 'witness' }], patroni: { members: [] }, kea: null, vip: null, ...o }))
  it('l\'arbitre n\'héberge pas de contrôleur', async () => {
    cl({ node: 'n3', role: 'witness' })
    expect((await admin.get('/api/samba')).json.witness).toBe(true)
    code(await admin.put('/api/samba/settings', RES), 409, 'samba_witness')
  })
  it('une réservation faite sur un autre nœud ne se gère pas d\'ici', async () => {
    cl({ node: 'n1' })
    expect((await admin.put('/api/samba/settings', RES)).status).toBe(200)
    cl({ node: 'n2', local_role: 'replica' })
    const g = (await admin.get('/api/samba')).json
    expect(g.otherNode).toBe(true); expect(g.settings.node).toBe('n1')
    code(await admin.put('/api/samba/settings', RES), 409, 'samba_other_node')
    await markDeployed()
    code(await admin.post('/api/samba/provision', {}), 409, 'samba_other_node')
    code(await admin.put('/api/samba/nets', { nets: ['10.30.0.0/24'] }), 409, 'samba_not_reserved')
  })
  it('B2.1 : contrôleur supplémentaire réservé depuis le leader, refusé sur l\'arbitre, un nœud inconnu ou en doublon', async () => {
    cl({ node: 'n1' })
    code(await admin.post('/api/samba/members', { node: 'n3', dc: 'dc2', address: '10.77.5.51' }), 409, 'samba_member_node')
    code(await admin.post('/api/samba/members', { node: 'n9', dc: 'dc2', address: '10.77.5.51' }), 409, 'samba_member_node')
    code(await admin.post('/api/samba/members', { node: 'n1', dc: 'dc2', address: '10.77.5.51' }), 409, 'samba_member_node')
    code(await admin.post('/api/samba/members', { node: 'n2', dc: 'dc1', address: '10.77.5.51' }), 409, 'samba_member_conflict')
    code(await admin.post('/api/samba/members', { node: 'n2', dc: 'dc2', address: '10.77.5.50' }), 409, 'samba_member_conflict')
    code(await admin.post('/api/samba/members', { node: 'n2', dc: 'dc 2', address: '10.77.5.51' }), 400, 'validation')
    const r = await admin.post('/api/samba/members', { node: 'n2', dc: 'DC2', address: '10.77.5.51' })
    expect(r.status, r.text).toBe(200); expect(r.json).toMatchObject({ node: 'n2', dc: 'dc2', address: '10.77.5.51', nets: ['10.77.5.0/24'] })
    code(await admin.post('/api/samba/members', { node: 'n2', dc: 'dc3', address: '10.77.5.52' }), 409, 'samba_member_node')
    const opts = (await admin.get('/api/system/render')).json.files.find((f: any) => f.path === 'named.conf.options')
    expect(opts.content).toContain('listen-on { !10.77.5.50; !10.77.5.51; any; };')
    // B4 : le renvoi suit les contrôleurs réservés
    expect((await admin.get('/api/system/render')).json.files.find((f: any) => f.path === 'named.conf.zones').content).toContain('forwarders { 10.77.5.50; 10.77.5.51; }; };')
    expect((await admin.get('/api/samba')).json.candidates).toEqual([])
    code(await admin.delete('/api/samba/settings'), 409, 'samba_members_left')
  })
  it('B2.1 : jonction depuis le nœud réservé, après le déploiement, mot de passe déposé en 0600 et absent de l\'audit', async () => {
    cl({ node: 'n2', local_role: 'replica' })
    const g = (await admin.get('/api/samba')).json
    expect(g.mine).toMatchObject({ kind: 'member', dc: 'dc2', address: '10.77.5.51' }); expect(g.otherNode).toBe(false)
    code(await admin.post('/api/samba/provision', {}), 409, 'samba_other_node')
    code(await admin.post('/api/samba/join', { password: 'Exist1ng-Admin-Pw' }), 409, 'samba_dns_not_deployed')
    await markDeployed()
    code(await admin.post('/api/samba/join', {}), 400, 'validation')
    code(await admin.post('/api/samba/join', { password: 'avec\tcontrôle' }), 400, 'validation')
    const r = await admin.post('/api/samba/join', { password: 'Exist1ng-Admin-Pw' })
    expect(r.status, r.text).toBe(200)
    expect(JSON.parse(readFileSync(REQ, 'utf8'))).toEqual({ action: 'join' })
    expect(JSON.parse(readFileSync(join(IN, 'join.json'), 'utf8'))).toEqual({ realm: 'corp.example.test', netbios: 'CORP', dc: 'dc2', address: '10.77.5.51', nets: ['10.77.5.0/24'], level: '2016', server: '10.77.5.50', account: 'Administrator' })
    expect(statSync(join(IN, 'admin.pw')).mode & 0o777).toBe(0o600)
    expect(await passwordSeen('Exist1ng-Admin-Pw')).toBe(false)
    rootDone()
    cl({ node: 'n1' })
    code(await admin.post('/api/samba/join', { password: 'Exist1ng-Admin-Pw' }), 409, 'samba_not_member')
  })
  it('B2.1 : rôles FSMO et retrait d\'un contrôleur parmi deux (mot de passe exigé)', async () => {
    provisioned({ peers: [{ name: 'DC1', fqdn: 'dc1.corp.example.test', addresses: ['10.77.5.50'] }, { name: 'DC2', fqdn: 'dc2.corp.example.test', addresses: ['10.77.5.51'] }],
      replication: { ok: true, partitions: [{ nc: 'DC=corp,DC=example,DC=test', failures: 0, lastSuccess: 'Mon Dec  7 15:00:00 2026 CET', lastAttempt: '', result: 'was successful' }] } })
    const s = (await admin.get('/api/samba')).json.status
    expect(s.peers).toHaveLength(2); expect(s.replication.partitions[0].failures).toBe(0)
    code(await admin.post('/api/samba/fsmo', {}), 400, 'validation')
    expect((await admin.post('/api/samba/fsmo', { password: 'Exist1ng-Admin-Pw' })).status).toBe(200)
    expect(readFileSync(join(IN, 'admin.pw'), 'utf8')).toBe('Exist1ng-Admin-Pw'); expect(JSON.parse(readFileSync(REQ, 'utf8'))).toEqual({ action: 'fsmo' })
    rootDone()
    code(await admin.post('/api/samba/uninstall', { realm: 'corp.example.test' }), 400, 'samba_password_needed')
    expect((await admin.post('/api/samba/uninstall', { realm: 'corp.example.test', password: 'Exist1ng-Admin-Pw' })).status).toBe(200)
    expect(readFileSync(join(IN, 'admin.pw'), 'utf8')).toBe('Exist1ng-Admin-Pw')
    expect(await passwordSeen('Exist1ng-Admin-Pw')).toBe(false)
    rootDone(); setStatus()
    expect((await admin.delete('/api/samba/members/n2')).status).toBe(200)
    expect((await admin.get('/api/system/render')).json.files.find((f: any) => f.path === 'named.conf.options').content).toContain('listen-on { !10.77.5.50; any; };')
    rmSync(CLUSTER, { force: true })
  })
  it('B2.1 : le routeur autorise sur un secondaire les seules actions qui n\'écrivent rien en base', async () => {
    const src = readFileSync(join(__dirname, '../server/utils/router.ts'), 'utf8')
    const set = /const REPLICA_WRITABLE = new Set\(\[([^\]]*)\]\)/.exec(src)![1]!
    for (const p of ['/samba/join', '/samba/fsmo', '/samba/start', '/samba/stop', '/samba/refresh', '/samba/uninstall']) expect(set).toContain(`'${p}'`)
    for (const p of ['/samba/settings', '/samba/members', '/samba/provision', '/samba/nets']) expect(set).not.toContain(`'${p}'`)
  })
})

describe('état publié par root', () => {
  it('valeurs piégées assainies', async () => {
    writeFileSync(STATUS, JSON.stringify({ at: 1, installed: 'oui', provisioned: true, domain: { realm: '<img src=x onerror=alert(1)>'.repeat(40), nets: 'x' }, directory: { schema: 'huit', fsmo: { pdc: 7 } }, node: 'root', secret: 'ne-doit-pas-sortir' }))
    const s = (await admin.get('/api/samba')).json.status
    expect(s.installed).toBe(false); expect(s.domain.realm.length).toBe(200); expect(s.domain.nets).toEqual([]); expect(s.directory.schema).toBeNull(); expect(s.directory.fsmo.pdc).toBeNull()
    expect(s.node).toBe('unknown'); expect(JSON.stringify(s)).not.toContain('ne-doit-pas-sortir')
    writeFileSync(STATUS, '{pas du json'); expect((await admin.get('/api/samba')).json.status).toBeNull()
  })
  it('codes d\'erreur traduits', async () => {
    const fr = (await import('../app/i18n/fr')).default as Record<string, string>, en = (await import('../app/i18n/en')).default as Record<string, string>
    for (const c of ['samba_witness', 'samba_busy', 'samba_other_node', 'samba_provisioned', 'samba_password_not_here', 'samba_not_reserved', 'samba_dns_not_deployed', 'samba_not_provisioned', 'samba_confirm_mismatch',
      'samba_not_clustered', 'samba_member_node', 'samba_member_conflict', 'samba_members_left', 'samba_not_member', 'samba_password_needed', 'samba_realm_zone_exists', 'samba_join_mode']) {
      expect(fr[`err.${c}`], c).toBeTruthy(); expect(en[`err.${c}`], c).toBeTruthy()
    }
  })
})

describe('B2.2 — rejoindre le domaine existant', () => {
  const EX = { ...RES, existing: { server: '10.77.5.10', account: 'adm-migration' } }
  it('réservation : serveur et compte validés, zone de renvoi déjà gérée tolérée (zone primaire refusée)', async () => {
    // la réservation laissée par la partie « cluster » a été faite sur n1 : libérée depuis n1, puis retour à un nœud seul
    writeFileSync(CLUSTER, JSON.stringify({ cluster: 'lab', node: 'n1', role: 'data', local_role: 'leader', at: Math.floor(Date.now() / 1000), bind: 'primary', etcd: { healthy: true, members: 3 }, peers: [], patroni: { members: [] }, kea: null, vip: null }))
    setStatus()
    const del = await admin.delete('/api/samba/settings'); expect(del.status, del.text).toBe(200)
    rmSync(CLUSTER, { force: true })
    for (const bad of [{ server: '10.77.5.50' }, { server: '10.77.5' }, { server: '10.77.5.10', account: 'adm;id' }, { server: '10.77.5.10', x: 1 }])
      code(await admin.put('/api/samba/settings', { ...RES, existing: bad }), 400, 'validation')
    const prim = await admin.post('/api/dns/zones', { name: 'corp.example.test', type: 'primary' })
    expect(prim.status, prim.text).toBe(200)
    code(await admin.put('/api/samba/settings', EX), 409, 'samba_realm_zone_exists')
    expect((await admin.delete(`/api/dns/zones/${prim.json.id}`)).status).toBe(200)
    const fw = await admin.post('/api/dns/zones', { name: 'corp.example.test', type: 'forward', forwarders: ['10.77.5.10'] })
    expect(fw.status, fw.text).toBe(200)
    code(await admin.put('/api/samba/settings', RES), 409, 'samba_realm_zone_exists')   // domaine neuf : toute zone homonyme reste refusée
    const r = await admin.put('/api/samba/settings', EX)
    expect(r.status, r.text).toBe(200); expect(r.json).toMatchObject({ existing: { server: '10.77.5.10', account: 'adm-migration' }, level: '2016' })
    const g = (await admin.get('/api/samba')).json
    expect(g.dns.forward).toMatchObject({ forwarders: ['10.77.5.10', '10.77.5.50'], conflict: false, ownForward: true, existing: true })
    expect((await rows("select detail from audit_log where action = 'samba_reserve' order by id desc limit 1"))[0].detail.existing).toEqual({ server: '10.77.5.10', account: 'adm-migration' })
    expect((await admin.delete(`/api/dns/zones/${fw.json.id}`)).status).toBe(200)
    const zf = (await admin.get('/api/system/render')).json.files.find((f: any) => f.path === 'named.conf.zones')
    expect(zf.content).toContain('zone "corp.example.test" { type forward; forward only; forwarders { 10.77.5.10; 10.77.5.50; }; };')
  })
  it('pas de création de domaine ; jonction du premier contrôleur par le contrôleur existant, avec le compte choisi', async () => {
    await markDeployed()
    code(await admin.post('/api/samba/provision', {}), 409, 'samba_join_mode')
    expect(existsSync(REQ)).toBe(false)
    const r = await admin.post('/api/samba/join', { password: 'Exist1ng-Admin-Pw' })
    expect(r.status, r.text).toBe(200)
    expect(JSON.parse(readFileSync(REQ, 'utf8'))).toEqual({ action: 'join' })
    expect(JSON.parse(readFileSync(join(IN, 'join.json'), 'utf8'))).toEqual({ realm: 'corp.example.test', netbios: 'CORP', dc: 'dc1', address: '10.77.5.50', nets: ['10.77.5.0/24'], level: '2016', server: '10.77.5.10', account: 'adm-migration' })
    expect(statSync(join(IN, 'admin.pw')).mode & 0o777).toBe(0o600)
    expect(await passwordSeen('Exist1ng-Admin-Pw')).toBe(false)
    expect((await rows("select detail from audit_log where action = 'samba_join' order by id desc limit 1"))[0].detail).toMatchObject({ server: '10.77.5.10', account: 'adm-migration', existing: true })
    rootDone()
  })
})

describe('B3 — SYSVOL copié depuis un contrôleur Windows', () => {
  const SV = join(TMP, 'sv.json')
  it('refusé sans contrôleur en service ; validation', async () => {
    code(await admin.post('/api/samba/sysvol', { password: 'Exist1ng-Admin-Pw' }), 409, 'samba_not_provisioned')
    provisioned({ directory: { fsmo: { pdc: 'WIN1' }, dcs: ['DC1', 'WIN1'], me: 'DC1' } })
    for (const bad of [{}, { password: '' }, { password: 'avec\tcontrôle' }, { password: 'x', force: 'oui' }, { password: 'x', extra: 1 }]) code(await admin.post('/api/samba/sysvol', bad), 400, 'validation')
    for (const c of [viewer, oper]) code(await c.post('/api/samba/sysvol', { password: 'x' }), 403, 'forbidden')
  })
  it('copie : serveur par défaut = contrôleur existant, compte de la jonction ; mot de passe en 0600, absent de l\'audit', async () => {
    const r = await admin.post('/api/samba/sysvol', { password: 'Exist1ng-Admin-Pw' })
    expect(r.status, r.text).toBe(200); expect(r.json.server).toBe('10.77.5.10')
    expect(JSON.parse(readFileSync(REQ, 'utf8'))).toEqual({ action: 'sysvol' })
    expect(JSON.parse(readFileSync(join(IN, 'sysvol.json'), 'utf8'))).toEqual({ mode: 'pull', server: '10.77.5.10', force: false })
    expect(statSync(join(IN, 'admin.pw')).mode & 0o777).toBe(0o600)
    code(await admin.post('/api/samba/sysvol', { password: 'Exist1ng-Admin-Pw' }), 409, 'samba_busy')
    rootDone()
    expect((await admin.post('/api/samba/sysvol', { password: 'Exist1ng-Admin-Pw', server: '10.77.5.11', force: true })).status).toBe(200)
    expect(JSON.parse(readFileSync(join(IN, 'sysvol.json'), 'utf8'))).toEqual({ mode: 'pull', server: '10.77.5.11', force: true })
    rootDone()
    code(await admin.post('/api/samba/sysvol', { password: 'x', server: '10.77.5.50' }), 409, 'samba_sysvol_server_ours')
    code(await admin.post('/api/samba/sysvol', { password: 'x', server: '10.77.5' }), 400, 'samba_sysvol_server')
    expect(await passwordSeen('Exist1ng-Admin-Pw')).toBe(false)
    expect((await rows("select detail from audit_log where action = 'samba_sysvol_pull' order by id desc limit 1"))[0].detail).toEqual({ server: '10.77.5.11', force: true })
  })
  it('retour arrière et contrôle : sans mot de passe ; émulateur PDC chez Ipnoria : copie refusée', async () => {
    expect((await admin.post('/api/samba/sysvol/restore', {})).status).toBe(200)
    expect(JSON.parse(readFileSync(join(IN, 'sysvol.json'), 'utf8'))).toEqual({ mode: 'restore' }); expect(existsSync(join(IN, 'admin.pw'))).toBe(false)
    rootDone()
    expect((await admin.post('/api/samba/sysvol/check', {})).status).toBe(200); rootDone()
    provisioned({ directory: { fsmo: { pdc: 'dc1' }, dcs: ['DC1', 'WIN1'], me: 'DC1' } })
    code(await admin.post('/api/samba/sysvol', { password: 'Exist1ng-Admin-Pw' }), 409, 'samba_sysvol_pdc_here')
    expect(existsSync(REQ)).toBe(false)
  })
  it('résultat publié par root relu et assaini ; routes permises sur un secondaire ; erreurs traduites', async () => {
    writeFileSync(SV, JSON.stringify({ at: 9, ok: false, mode: 'pull', reason: 'local_changes', localChanges: ['scripts/logon.cmd'], localChangesCount: 1, firstPull: false, server: '10.77.5.10' }))
    expect((await admin.get('/api/samba')).json.sysvol).toMatchObject({ reason: 'local_changes', localChanges: ['scripts/logon.cmd'], localChangesCount: 1 })
    const src = readFileSync(join(__dirname, '../server/utils/router.ts'), 'utf8')
    for (const p of ['/samba/sysvol', '/samba/sysvol/restore', '/samba/sysvol/check']) expect(src).toContain(`'${p}'`)
    const fr = (await import('../app/i18n/fr')).default as Record<string, string>, en = (await import('../app/i18n/en')).default as Record<string, string>
    for (const c of ['samba_sysvol_pdc_here', 'samba_sysvol_server', 'samba_sysvol_server_ours']) { expect(fr[`err.${c}`], c).toBeTruthy(); expect(en[`err.${c}`], c).toBeTruthy() }
  })
})

describe('B2.2 — retrait d\'un contrôleur disparu (dernier contrôleur Windows)', () => {
  it('confirmé par son nom ; refusé pour un contrôleur d\'Ipnoria, un nom inconnu ou un détenteur de rôle ; aucun mot de passe', async () => {
    provisioned({ directory: { fsmo: { pdc: 'DC1', rid: 'WIN1' }, dcs: ['DC1', 'WIN1', 'WIN2'], me: 'DC1' } })
    for (const bad of [{ name: 'WIN2' }, { name: 'WIN2', confirm: 'WIN2', password: 'x' }, { name: 'WIN 2', confirm: 'WIN 2' }]) code(await admin.post('/api/samba/removedc', bad), 400, 'validation')
    code(await admin.post('/api/samba/removedc', { name: 'WIN2', confirm: 'WIN1' }), 400, 'samba_confirm_mismatch')
    code(await admin.post('/api/samba/removedc', { name: 'dc1', confirm: 'DC1' }), 409, 'samba_removedc_ours')
    code(await admin.post('/api/samba/removedc', { name: 'WIN9', confirm: 'WIN9' }), 409, 'samba_removedc_unknown')
    code(await admin.post('/api/samba/removedc', { name: 'WIN1', confirm: 'win1' }), 409, 'samba_removedc_roles')
    for (const c of [viewer, oper]) code(await c.post('/api/samba/removedc', { name: 'WIN2', confirm: 'WIN2' }), 403, 'forbidden')
    expect(existsSync(REQ)).toBe(false)
    const r = await admin.post('/api/samba/removedc', { name: 'win2', confirm: 'WIN2' })
    expect(r.status, r.text).toBe(200)
    expect(JSON.parse(readFileSync(REQ, 'utf8'))).toEqual({ action: 'removedc' })
    expect(JSON.parse(readFileSync(join(IN, 'removedc.json'), 'utf8'))).toEqual({ name: 'WIN2' }); expect(existsSync(join(IN, 'admin.pw'))).toBe(false)
    expect((await rows("select detail from audit_log where action = 'samba_removedc' order by id desc limit 1"))[0].detail).toEqual({ name: 'WIN2' })
    rootDone()
    const src = readFileSync(join(__dirname, '../server/utils/router.ts'), 'utf8'); expect(src).toContain("'/samba/removedc'")
    const fr = (await import('../app/i18n/fr')).default as Record<string, string>, en = (await import('../app/i18n/en')).default as Record<string, string>
    for (const c of ['samba_removedc_ours', 'samba_removedc_unknown', 'samba_removedc_roles']) { expect(fr[`err.${c}`], c).toBeTruthy(); expect(en[`err.${c}`], c).toBeTruthy() }
  })
})

describe('B3b — synchronisation automatique de SYSVOL (compte machine)', () => {
  it('maintenant / forcer / marche / arrêt : simple demande, aucun mot de passe ; état publié relu', async () => {
    provisioned({ directory: { fsmo: { pdc: 'DC1' }, dcs: ['DC1', 'DC2'], me: 'DC2' } })
    for (const bad of [{}, { action: 'rm' }, { action: 'now', password: 'x' }]) code(await admin.post('/api/samba/sysvol/auto', bad), 400, 'validation')
    for (const c of [viewer, oper]) code(await c.post('/api/samba/sysvol/auto', { action: 'now' }), 403, 'forbidden')
    for (const [action, mode] of [['now', 'auto'], ['force', 'auto-force'], ['on', 'auto-on'], ['off', 'auto-off']]) {
      const r = await admin.post('/api/samba/sysvol/auto', { action })
      expect(r.status, r.text).toBe(200)
      expect(JSON.parse(readFileSync(join(IN, 'sysvol.json'), 'utf8'))).toEqual({ mode }); expect(existsSync(join(IN, 'admin.pw'))).toBe(false)
      rootDone()
    }
    expect((await rows("select detail from audit_log where action = 'samba_sysvol_auto' order by id desc limit 1"))[0].detail).toEqual({ action: 'off' })
    writeFileSync(join(TMP, 'sva.json'), JSON.stringify({ mode: 'auto', state: 'conflict', at: 5, source: 'DC1', localChanges: ['scripts/a.cmd'], localChangesCount: 1 }))
    expect((await admin.get('/api/samba')).json.sysvolAuto).toMatchObject({ state: 'conflict', source: 'DC1', localChanges: ['scripts/a.cmd'] })
    expect(readFileSync(join(__dirname, '../server/utils/router.ts'), 'utf8')).toContain("'/samba/sysvol/auto'")
  })
})
