// B2.0 — contrôleur de domaine Samba AD hébergé : validation des demandes de la console, mot de passe généré, lecture bornée de l'état publié par root,
// dépôt de la demande (fichiers et droits) et exclusion de l'adresse du contrôleur dans named.conf.options. Les règles de la console et celles de root
// (samba-helper.py) doivent dire la même chose : un test différentiel fait passer les mêmes valeurs par les deux.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'

const TMP = mkdtempSync(join(tmpdir(), 'ddi-samba-unit-'))
process.env.DDI_SAMBA_HELPER_ROOTS = TMP   // samba-helper.py ne lit que dans ses dossiers autorisés
process.env.DDI_SAMBA_STATUS = join(TMP, 'status.json'); process.env.DDI_SAMBA_RESULT = join(TMP, 'result.json'); process.env.DDI_GENERATED_DIR = TMP
const ROOT = resolve(__dirname, '../..')
const HELPER = join(ROOT, 'src/rootfs/usr/local/lib/ddibuntu/samba-helper.py')
let s: typeof import('../server/utils/samba')
let render: typeof import('../server/utils/render')
beforeAll(async () => { s = await import('../server/utils/samba'); render = await import('../server/utils/render') })

const GOOD = { realm: 'corp.example.test', netbios: 'CORP', dc: 'dc1', address: '10.77.5.50', nets: ['10.77.5.0/24'] }
/** Verdict de root sur le même provision.json (sans le mot de passe) : true = accepté. */
function rootAccepts(d: Record<string, unknown>): boolean {
  const f = join(TMP, 'p.json'); writeFileSync(f, JSON.stringify(d))
  return spawnSync('python3', ['-I', HELPER, 'check-provision', f], { encoding: 'utf8' }).status === 0
}
function rootPassword(pw: string, meta = { ...GOOD, level: '2016' }): boolean {
  const f = join(TMP, 'pw'); writeFileSync(f, pw)
  return spawnSync('python3', ['-I', HELPER, 'check-password', f, JSON.stringify(meta)], { encoding: 'utf8' }).status === 0
}
const parse = (b: unknown) => s.provisionBody.safeParse(b)

describe('provisionBody', () => {
  it('accepte et normalise une réservation valide', () => {
    const r = parse({ ...GOOD, realm: ' Corp.Example.Test. ', netbios: 'corp', dc: 'DC1', nets: ['10.77.5.7/24', '10.77.5.0/24'] })
    expect(r.success).toBe(true)
    if (r.success) expect(r.data).toEqual({ realm: 'corp.example.test', netbios: 'CORP', dc: 'dc1', address: '10.77.5.50', nets: ['10.77.5.0/24'], level: '2016', password: null, existing: null })
  })
  const cases: Array<[string, Record<string, unknown>]> = [
    ['domaine sans point', { realm: 'corp' }], ['étiquette vide', { realm: 'corp..test' }], ['dernier niveau numérique', { realm: 'corp.example.1' }], ['souligné', { realm: 'co_rp.test' }],
    ['retour à la ligne', { realm: 'corp.example.test\ninclude = /etc/shadow' }], ['NetBIOS trop long', { netbios: 'CORPORATIONLONGUE' }], ['NetBIOS réservé', { netbios: 'DOMAIN' }],
    ['NetBIOS commençant par un chiffre', { netbios: '1CORP' }], ['contrôleur = domaine', { dc: 'corp' }], ['contrôleur trop long', { dc: 'controleur-tres-long' }], ['espace', { dc: 'dc 1' }],
    ['bouclage', { address: '127.0.0.1' }], ['lien local', { address: '169.254.1.1' }], ['multidiffusion', { address: '224.0.0.5' }], ['IPv6', { address: 'fe80::1' }],
    ['adresse piégée', { address: '10.77.5.50; id' }], ['réseau /0', { nets: ['0.0.0.0/0'] }], ['réseau trop large', { nets: ['10.0.0.0/4'] }], ['réseau IPv6', { nets: ['2001:db8::/32'] }],
    ['aucun réseau', { nets: [] }], ['niveau non proposé', { level: '2008_R2' }],
  ]
  it.each(cases)('refuse : %s — et root aussi', (_n, patch) => {
    const d = { ...GOOD, ...patch }
    expect(parse(d).success).toBe(false)
    expect(rootAccepts(d)).toBe(false)
  })
  it('root accepte ce que la console accepte', () => { expect(rootAccepts({ ...GOOD, level: '2016' })).toBe(true) })
  it('refuse un champ inconnu (console et root)', () => {
    expect(parse({ ...GOOD, extra: 1 }).success).toBe(false)
    expect(rootAccepts({ ...GOOD, extra: 1 })).toBe(false)
  })
  it.each([['trop court', 'Court-1!'], ['deux catégories', 'toutminuscule-sans-chiffre'], ['nom du compte', 'Administrator-Passw0rd-1'], ['nom du domaine', 'Corp-Passw0rd-12345'],
    ['caractère de contrôle', 'Lab-Ctrl-Pass\tw0rd-7']])('refuse un mot de passe (%s) — et root aussi', (_n, pw) => {
    expect(parse({ ...GOOD, password: pw }).success).toBe(false)
    expect(rootPassword(pw)).toBe(false)
  })
  it('accepte un mot de passe solide (console et root)', () => {
    expect(parse({ ...GOOD, password: 'Lab-Ctrl-Passw0rd-7!' }).success).toBe(true)
    expect(rootPassword('Lab-Ctrl-Passw0rd-7!')).toBe(true)
  })
})

/** B2.2 : verdict de root sur join.json (contrôleur qui rejoint un domaine existant, compte d'administration choisi). */
function rootJoin(d: Record<string, unknown>): Record<string, unknown> | null {
  const f = join(TMP, 'j.json'); writeFileSync(f, JSON.stringify(d))
  const r = spawnSync('python3', ['-I', HELPER, 'check-join', f], { encoding: 'utf8' })
  return r.status === 0 ? JSON.parse(r.stdout) : null
}
describe('B2.2 — rejoindre le domaine existant', () => {
  const EX = { ...GOOD, existing: { server: '10.77.5.10', account: 'adm-migration' } }
  it('accepte serveur et compte (compte par défaut Administrator), niveau 2016', () => {
    const r = parse(EX)
    expect(r.success).toBe(true)
    if (r.success) { expect(r.data.existing).toEqual({ server: '10.77.5.10', account: 'adm-migration' }); expect(r.data.level).toBe('2016') }
    const d = parse({ ...GOOD, existing: { server: ' 10.77.5.10 ' } })
    expect(d.success && d.data.existing).toEqual({ server: '10.77.5.10', account: 'Administrator' })
  })
  it.each([['même adresse que ce contrôleur', { server: '10.77.5.50' }], ['adresse invalide', { server: '10.77.5' }], ['bouclage', { server: '127.0.0.1' }],
    ['compte avec espace', { server: '10.77.5.10', account: 'adm migration' }], ['compte piégé', { server: '10.77.5.10', account: 'adm;id' }], ['compte trop long', { server: '10.77.5.10', account: 'a'.repeat(21) }],
    ['champ inconnu', { server: '10.77.5.10', x: 1 }]])('refuse : %s', (_n, ex) => { expect(parse({ ...GOOD, existing: ex }).success).toBe(false) })
  it('root : même compte accepté, compte piégé refusé, compte par défaut Administrator', () => {
    const j = { ...GOOD, level: '2016', server: '10.77.5.10' }
    expect(rootJoin({ ...j, account: 'adm-migration' })).toMatchObject({ server: '10.77.5.10', account: 'adm-migration' })
    expect(rootJoin(j)).toMatchObject({ account: 'Administrator' })
    for (const bad of ['adm;id', 'adm migration', '-x', 'a'.repeat(21), '']) { expect(rootJoin({ ...j, account: bad })).toBeNull(); expect(s.normAdminAccount(bad)).toBeNull() }
    expect(rootJoin({ ...j, server: '10.77.5.50' })).toBeNull()
  })
  it('renvoi DNS : le contrôleur existant d\'abord, puis ceux d\'Ipnoria', () => {
    const base = { realm: GOOD.realm, netbios: 'CORP', dc: 'dc1', address: '10.77.5.50', nets: GOOD.nets, level: '2016', node: 'standalone', at: 1 } as any
    expect(s.hostedForwarders(base)).toEqual(['10.77.5.50'])
    expect(s.hostedForwarders({ ...base, existing: { server: '10.77.5.10', account: 'Administrator' } })).toEqual(['10.77.5.10', '10.77.5.50'])
  })
})

describe('genAdminPassword', () => {
  it('produit 24 caractères, les quatre catégories, toujours accepté par la console et par root', () => {
    const seen = new Set<string>()
    for (let i = 0; i < 40; i++) {
      const pw = s.genAdminPassword()
      expect(pw).toHaveLength(24)
      expect(s.passwordProblem(pw, { realm: GOOD.realm, netbios: GOOD.netbios, dc: GOOD.dc })).toBeNull()
      seen.add(pw)
    }
    expect(seen.size).toBe(40)
    expect(rootPassword(s.genAdminPassword())).toBe(true)
  })
})

describe('B3b — parseSambaSysvolAuto', () => {
  it('états connus seulement ; source, compteurs et conflits bornés ; valeurs piégées écartées', () => {
    expect(s.parseSambaSysvolAuto(JSON.stringify({ mode: 'auto', state: 'copied', at: 3, source: 'dc1', server: '10.77.5.10', counts: { files: 9, added: 1, changed: 2, removed: 0 } })))
      .toMatchObject({ state: 'copied', source: 'DC1', server: '10.77.5.10', counts: { added: 1, changed: 2 } })
    const c = s.parseSambaSysvolAuto(JSON.stringify({ mode: 'auto', state: 'conflict', at: 3, localChanges: Array.from({ length: 150 }, (_, i) => `scripts/f${i}`), localChangesCount: 150 }))!
    expect(c.localChanges).toHaveLength(100); expect(c.localChangesCount).toBe(150)
    expect(s.parseSambaSysvolAuto(JSON.stringify({ mode: 'auto', state: 'error', at: 3, message: 'x'.repeat(900) }))!.message).toHaveLength(400)
    expect(s.parseSambaSysvolAuto(JSON.stringify({ mode: 'auto', state: 'copied', at: 3, source: 'DC1;id', server: '1.2.3.4; id' }))).toMatchObject({ source: null, server: null })
    for (const bad of ['{x', JSON.stringify({ mode: 'pull', state: 'copied' }), JSON.stringify({ mode: 'auto', state: 'rm' })]) expect(s.parseSambaSysvolAuto(bad)).toBeNull()
  })
})

describe('B3 — parseSambaSysvol (résultat de root relu comme hostile)', () => {
  const G = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
  it('copie réussie : compteurs, contrôle, compte ; valeurs piégées écartées', () => {
    const r = s.parseSambaSysvol(JSON.stringify({ at: 5, ok: true, mode: 'pull', server: '10.77.5.10', source: 'WIN1', account: 'adm-mig', forced: true, seconds: 3.2,
      counts: { files: 12, dirs: 4, bytes: 2048, added: 3, changed: 1, removed: 2, overwrittenLocal: 1 }, removed: ['scripts/old.cmd', 7],
      reset: { ok: true, message: '' }, check: { directory: 3, folders: 3, missingFolders: [G, '<img src=x>', '../etc'], orphanFolders: [], acl: { ok: true, message: '' } }, secret: 'non' }))!
    expect(r).toMatchObject({ ok: true, mode: 'pull', server: '10.77.5.10', source: 'WIN1', account: 'adm-mig', forced: true, counts: { files: 12, removed: 2 }, removed: ['scripts/old.cmd'] })
    expect(r.check!.missingFolders).toEqual([G]); expect(JSON.stringify(r)).not.toContain('secret')
    expect(s.parseSambaSysvol(JSON.stringify({ at: 1, ok: true, mode: 'pull', account: 'adm;id', server: '127.0.0.1; id' }))).toMatchObject({ account: undefined, server: undefined })
  })
  it('refus pour fichiers changés localement : liste bornée ; échec : message borné ; mode inconnu : rien', () => {
    const r = s.parseSambaSysvol(JSON.stringify({ at: 2, ok: true, mode: 'pull', reason: 'local_changes', localChanges: Array.from({ length: 300 }, (_, i) => `scripts/f${i}.cmd`), localChangesCount: 300, firstPull: false }))!
    expect(r.ok).toBe(false); expect(r.localChanges).toHaveLength(100); expect(r.localChangesCount).toBe(300)
    expect(s.parseSambaSysvol(JSON.stringify({ at: 3, ok: false, mode: 'restore', message: 'x'.repeat(900) }))!.message).toHaveLength(400)
    expect(s.parseSambaSysvol(JSON.stringify({ mode: 'rm -rf', ok: true }))).toBeNull(); expect(s.parseSambaSysvol('{pas du json')).toBeNull()
  })
})

describe('parseSambaStatus', () => {
  it('heure signée : booléens stricts, absente → null', () => {
    expect(s.parseSambaStatus(JSON.stringify({ at: 1, ntp: { chrony: true, configured: 'true', signd: 1, listening: true, extra: 'x' } }))!.ntp).toEqual({ chrony: true, configured: false, signd: false, listening: true })
    expect(s.parseSambaStatus(JSON.stringify({ at: 1 }))!.ntp).toBeNull()
  })
  it('relit un état normal', () => {
    const st = s.parseSambaStatus(JSON.stringify({ at: 1, installed: true, version: '2:4.19.5+dfsg-4ubuntu9.9', cveFixed: true, cveMin: '2:4.19.5+dfsg-4ubuntu9.7', provisioned: true,
      domain: { realm: 'corp.example.test', netbios: 'CORP', dc: 'dc1', address: '10.77.5.50', nets: ['10.77.5.0/24'], level: '2016', iface: 'eth0', at: 5 },
      directory: { domain_level: 7, forest_level: 7, dc_level: 7, schema: 88, fsmo: { pdc: 'DC1', rid: 'DC1' }, dcs: ['DC1'], me: 'DC1', users: 3, computers: 1, gpos: 2 },
      active: true, enabled: true, addressUp: true, bindExcluded: true, listening: { ldap: true, ldaps: true, kerberos: true, dns: true }, removed: 0, node: 'standalone' }))
    expect(st?.directory?.schema).toBe(88)
    expect(st?.directory?.fsmo.pdc).toBe('DC1')
    expect(st?.directory?.fsmo.naming).toBeNull()
    expect(st?.domain?.realm).toBe('corp.example.test')
  })
  it('ramène les valeurs piégées à des valeurs sûres', () => {
    const st = s.parseSambaStatus(JSON.stringify({ at: 1, installed: 'yes', provisioned: 1, cveFixed: 'oui', bindExcluded: 'true', node: '<script>', removed: -4,
      domain: { realm: 'x'.repeat(5000), nets: Array.from({ length: 500 }, () => '1.2.3.0/24'), at: 'demain' }, directory: { schema: 1e12, fsmo: { pdc: { $gt: 1 } }, dcs: 'DC1' } }))
    expect(st?.installed).toBe(false); expect(st?.provisioned).toBe(false); expect(st?.cveFixed).toBeNull(); expect(st?.bindExcluded).toBeNull()
    expect(st?.node).toBe('unknown'); expect(st?.removed).toBe(0)
    expect(st?.domain?.realm).toHaveLength(200); expect(st?.domain?.nets).toHaveLength(50); expect(st?.domain?.at).toBeNull()
    expect(st?.directory?.schema).toBeNull(); expect(st?.directory?.fsmo.pdc).toBeNull(); expect(st?.directory?.dcs).toEqual([])
  })
  it('refuse un document illisible', () => { expect(s.parseSambaStatus('{')).toBeNull(); expect(s.parseSambaStatus('[]')).toBeNull(); expect(s.parseSambaStatus('{"at":"x"}')).toBeNull() })
})

describe('depositSambaRequest', () => {
  it('écrit provision.json, admin.pw en 0600 puis la demande, sans le mot de passe dans la demande', async () => {
    await s.depositSambaRequest({ action: 'provision', provision: { ...GOOD, level: '2016' }, password: 'Lab-Ctrl-Passw0rd-7!' })
    expect(JSON.parse(readFileSync(join(TMP, '.samba-request'), 'utf8'))).toEqual({ action: 'provision' })
    expect(statSync(join(TMP, 'samba-in/admin.pw')).mode & 0o777).toBe(0o600)
    expect(readFileSync(join(TMP, 'samba-in/admin.pw'), 'utf8')).toBe('Lab-Ctrl-Passw0rd-7!')
    expect(readFileSync(join(TMP, 'samba-in/provision.json'), 'utf8')).not.toContain('Passw0rd')
    expect(await s.sambaRequestPending()).toBe(true)
  })
  it('repart d\'un dossier propre : un ancien mot de passe ne reste pas à côté d\'une autre demande', async () => {
    await s.depositSambaRequest({ action: 'nets', nets: ['10.30.0.0/24'] })
    expect(existsSync(join(TMP, 'samba-in/admin.pw'))).toBe(false)
    expect(JSON.parse(readFileSync(join(TMP, 'samba-in/nets.json'), 'utf8'))).toEqual({ nets: ['10.30.0.0/24'] })
    await s.depositSambaRequest({ action: 'stop' })
    expect(existsSync(join(TMP, 'samba-in'))).toBe(false)
    rmSync(join(TMP, '.samba-request'))
  })
  it('le dépôt de la console est accepté par root (check)', async () => {
    await s.depositSambaRequest({ action: 'provision', provision: { ...GOOD, level: '2016' }, password: s.genAdminPassword() })
    const r = spawnSync('bash', [join(ROOT, 'src/rootfs/usr/local/sbin/ddibuntu-samba'), 'check', join(TMP, 'samba-in')], { encoding: 'utf8', env: { ...process.env, DDI_LIBDIR: join(ROOT, 'src/rootfs/usr/local/lib/ddibuntu'), DDI_SAMBA_PYTHON: 'python3' } })
    expect(r.status).toBe(0)
    expect(JSON.parse(r.stdout).address).toBe('10.77.5.50')
  })
})

describe('named.conf.options : exclusion de l\'adresse du contrôleur', () => {
  it('sans réservation : rendu inchangé', () => {
    expect(render.renderNamedOptions({ ...render.DNS_DEFAULTS }, false)).toContain('  listen-on { any; };')
  })
  it('avec réservation : « !adresse; » en tête, avant « any » ou la liste choisie', () => {
    expect(render.renderNamedOptions({ ...render.DNS_DEFAULTS, listenExclude: ['10.77.5.50'] }, false)).toContain('  listen-on { !10.77.5.50; any; };')
    expect(render.renderNamedOptions({ ...render.DNS_DEFAULTS, listenOn: ['10.77.5.1'], listenExclude: ['10.77.5.50'] }, false)).toContain('  listen-on { !10.77.5.50; 10.77.5.1; };')
  })
  it('root reconnaît l\'exclusion dans le rendu de la console', () => {
    const f = join(TMP, 'named.conf.options')
    writeFileSync(f, render.renderNamedOptions({ ...render.DNS_DEFAULTS, listenExclude: ['10.77.5.50'] }, false))
    expect(spawnSync('python3', ['-I', HELPER, 'listen-excluded', f, '10.77.5.50']).status).toBe(0)
    writeFileSync(f, render.renderNamedOptions({ ...render.DNS_DEFAULTS }, false))
    expect(spawnSync('python3', ['-I', HELPER, 'listen-excluded', f, '10.77.5.50']).status).toBe(1)
  })
})

describe('B2.1 : plusieurs contrôleurs', () => {
  const S = { realm: 'corp.example.test', netbios: 'CORP', dc: 'dc1', address: '10.77.5.50', nets: ['10.77.5.0/24'], level: '2016', node: 'n1', at: 1, generation: 1 }
  it('toutes les adresses réservées sont exclues, sans doublon ni valeur piégée', () => {
    expect(s.reservedAddresses(null)).toEqual([])
    expect(s.reservedAddresses({ ...S, members: [{ node: 'n2', dc: 'dc2', address: '10.77.5.51', nets: [], at: 1, generation: 2 }, { node: 'n3', dc: 'dc3', address: '10.77.5.51; any', nets: [], at: 1, generation: 3 }] }))
      .toEqual(['10.77.5.50', '10.77.5.51'])
  })
  it('memberBody : nœud, nom et adresse validés', () => {
    expect(s.memberBody.safeParse({ node: 'n2', dc: 'DC2', address: '10.77.5.51' }).success).toBe(true)
    for (const bad of [{ node: 'N2' }, { node: '../x' }, { dc: 'dc 2' }, { address: '127.0.0.1' }, { nets: ['0.0.0.0/0'] }, { extra: 1 }])
      expect(s.memberBody.safeParse({ node: 'n2', dc: 'dc2', address: '10.77.5.51', ...bad }).success).toBe(false)
  })
  it('mot de passe d\'un compte existant : pas de complexité, mais aucun caractère de contrôle (comme root)', () => {
    expect(s.existingPassword.safeParse('court').success).toBe(true)
    expect(s.existingPassword.safeParse('a\tb').success).toBe(false)
    expect(s.existingPassword.safeParse('').success).toBe(false)
  })
})

describe('B2.1 : krb5.conf et /etc/hosts écrits par root', () => {
  const meta = { realm: 'corp.example.test', netbios: 'CORP', dc: 'dc2', address: '10.77.5.51', nets: ['10.77.5.0/24'], level: '2016' }
  const peersFile = (peers: unknown[]) => { const f = join(TMP, 'peers.json'); writeFileSync(f, JSON.stringify({ peers })); return f }
  const metaFile = () => { const f = join(TMP, 'meta.json'); writeFileSync(f, JSON.stringify(meta)); return f }
  const G1 = '5dbf7308-4397-427c-9543-b1dc980b48b6', G2 = '16ab0e91-846b-4ba3-9ca7-e3ababa6fd23'
  it('krb5.conf : KDC du contrôleur local d\'abord (même absent du DNS), puis les pairs ; aucune recherche DNS', () => {
    const r = spawnSync('python3', ['-I', HELPER, 'render-krb5', metaFile(), peersFile([{ fqdn: 'dc1.corp.example.test', guid: G1, addresses: ['10.77.5.50'] }, { fqdn: 'dc2.corp.example.test', guid: G2, addresses: [] }])], { encoding: 'utf8' })
    expect(r.status).toBe(0)
    expect(r.stdout.match(/kdc = [0-9.]+/g)).toEqual(['kdc = 10.77.5.51', 'kdc = 10.77.5.50'])
    expect(r.stdout).toContain('dns_lookup_kdc = false')
    expect(r.stdout).toContain('default_realm = CORP.EXAMPLE.TEST')
  })
  it('krb5.conf : pair piégé ignoré (nom hors du domaine, GUID invalide, adresse invalide)', () => {
    const r = spawnSync('python3', ['-I', HELPER, 'render-krb5', metaFile(), peersFile([{ fqdn: 'x.evil.test\nkdc = 6.6.6.6', guid: G1, addresses: ['10.0.0.1'] }, { fqdn: 'dc3.corp.example.test', guid: 'pas-un-guid', addresses: ['10.0.0.2'] }, { fqdn: 'dc4.corp.example.test', guid: G2, addresses: ['10.0.0.3; x', '127.0.0.1'] }])], { encoding: 'utf8' })
    expect(r.status).toBe(0)
    expect(r.stdout.match(/kdc = [0-9.]+/g)).toEqual(['kdc = 10.77.5.51'])
    expect(r.stdout).not.toContain('6.6.6.6')
  })
  it('/etc/hosts : bloc géré réécrit, reste du fichier conservé, bloc retiré quand il n\'y a plus de contrôleur', () => {
    const hosts = join(TMP, 'hosts'); writeFileSync(hosts, '127.0.0.1 localhost\n10.0.0.9 autre.example.test\n')
    const env = { ...process.env, DDI_SAMBA_HELPER_FILES: hosts }
    const run = (peers: unknown[]) => spawnSync('python3', ['-I', HELPER, 'hosts-sync', hosts, peersFile(peers), 'corp.example.test', metaFile()], { encoding: 'utf8', env }).status
    expect(run([{ fqdn: 'dc1.corp.example.test', guid: G1, addresses: ['10.77.5.50'] }, { fqdn: 'dc2.corp.example.test', guid: G2, addresses: [] }])).toBe(3)
    const t1 = readFileSync(hosts, 'utf8')
    expect(t1.startsWith('127.0.0.1 localhost\n10.0.0.9 autre.example.test\n# BEGIN ipnoria-samba')).toBe(true)
    expect(t1).toContain(`10.77.5.50\tdc1.corp.example.test dc1 ${G1}._msdcs.corp.example.test`)
    expect(t1).toContain(`10.77.5.51\tdc2.corp.example.test dc2 ${G2}._msdcs.corp.example.test`)   // contrôleur local : adresse de sa description
    expect(run([{ fqdn: 'dc1.corp.example.test', guid: G1, addresses: ['10.77.5.50'] }, { fqdn: 'dc2.corp.example.test', guid: G2, addresses: [] }])).toBe(0)   // inchangé
    expect(run([])).toBe(3)
    expect(readFileSync(hosts, 'utf8')).toBe('127.0.0.1 localhost\n10.0.0.9 autre.example.test\n')
  })
  it('/etc/hosts : un autre fichier hors des dossiers autorisés est refusé', () => {
    const other = join(tmpdir(), `hosts-${process.pid}`); writeFileSync(other, 'x\n')
    const r = spawnSync('python3', ['-I', HELPER, 'hosts-sync', other, peersFile([]), 'corp.example.test'], { encoding: 'utf8', env: { ...process.env, DDI_SAMBA_HELPER_ROOTS: TMP, DDI_SAMBA_HELPER_FILES: '/nonexistent' } })
    expect(r.status).not.toBe(0); rmSync(other)
  })
})

describe('B3c — parseSambaRoles', () => {
  it('lit un état sain et borne les valeurs', () => {
    const r = s.parseSambaRoles(JSON.stringify({ at: 5, enabled: true, state: 'ok', moved: ['pdc', 'rid', 'rm -rf'], seized: [], waiting: ['schema'], holders: ['dc1', 'x;y'], message: '', mine: 99 }))!
    expect(r).toMatchObject({ enabled: true, state: 'ok', moved: ['pdc', 'rid'], waiting: ['schema'], holders: ['DC1'], message: null, mine: 7 })
  })
  it('refuse un état inconnu ou un texte invalide', () => {
    expect(s.parseSambaRoles(JSON.stringify({ state: 'pwn' }))).toBeNull()
    expect(s.parseSambaRoles('pas du json')).toBeNull()
    expect(s.parseSambaRoles(JSON.stringify({ state: 'blocked', message: 'x'.repeat(900) }))!.message!.length).toBe(400)
  })
})

describe('B3d — conflits de SYSVOL par stratégie et quarantaine', () => {
  const G = '{6AC1786C-016F-11D2-945F-00C04FB984F9}'
  it('lit les stratégies en conflit, rejette les identifiants piégés', () => {
    const c = s.parseSambaSysvolAuto(JSON.stringify({ mode: 'auto', state: 'conflict', at: 3, other: 2,
      policies: [{ guid: G.toLowerCase(), name: 'Postes', files: 3 }, { guid: '../x', name: 'pwn', files: 1 }, 'rm', { guid: G, name: 'N'.repeat(300), files: -4 }] }))!
    expect(c.policies).toHaveLength(2)
    expect(c.policies[0]).toEqual({ guid: G, name: 'Postes', files: 3 })
    expect(c.policies[1]!.name).toHaveLength(100)
    expect(c.other).toBe(2)
    expect(s.parseSambaSysvolAuto(JSON.stringify({ mode: 'auto', state: 'copied', at: 3 }))!.policies).toEqual([])
  })
  it('lit la quarantaine publiée comme hostile', () => {
    const t = JSON.stringify({ entries: [{ id: '20261209T140700Z', at: 5, files: 4, policies: [{ guid: G, name: 'A', files: 2 }],
      gpos: [{ guid: G, name: 'A', restored: true, newName: 'A (récupérée 2026-12-09)' }, { guid: 'x', name: 'pwn' }] }, { id: '../etc', at: 1 }, null] })
    const q = s.parseSambaQuarantine(t)
    expect(q).toHaveLength(1)
    expect(q[0]).toMatchObject({ id: '20261209T140700Z', files: 4 })
    expect(q[0]!.gpos).toEqual([{ guid: G, name: 'A', restored: true, newName: 'A (récupérée 2026-12-09)' }])
    for (const bad of ['{x', '[]', JSON.stringify({ entries: 'x' })]) expect(s.parseSambaQuarantine(bad)).toEqual([])
    expect(s.parseSambaQuarantine(JSON.stringify({ entries: Array.from({ length: 30 }, () => ({ id: '20261209T140700Z' })) }))).toHaveLength(10)
  })
  it('accepte les modes de résolution dans le résultat publié', () => {
    expect(s.parseSambaSysvol(JSON.stringify({ mode: 'resolve', ok: false, at: 1, message: 'refus' }))).toMatchObject({ mode: 'resolve', ok: false, message: 'refus' })
    expect(s.parseSambaSysvol(JSON.stringify({ mode: 'pwn', ok: true }))).toBeNull()
  })
})
