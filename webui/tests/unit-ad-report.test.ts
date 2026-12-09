// B1 — règles du rapport de compatibilité (pures) : chemin proposé selon la source et le niveau fonctionnel, constats, vagues de bascule,
// profondeur d'imbrication des groupes (cycles compris).
import { describe, expect, it } from 'vitest'
import { assessReport, nestingDepth } from '../server/utils/ad-report'
import type { AdRawReport } from '../server/utils/ad-report'

const raw = (o: Partial<AdRawReport> = {}, lvl = 7): AdRawReport => ({
  at: 1, server: 'ldaps://dc1.corp.test', source: 'microsoft',
  rootDse: { defaultNamingContext: 'DC=corp,DC=test', dnsHostName: 'dc1.corp.test', domainLevel: lvl, forestLevel: lvl, dcLevel: lvl, vendor: '' },
  schemaVersion: 88, exchangeSchema: null, dcs: [{ name: 'DC1', os: 'Windows Server 2022 Standard' }], fsmo: { pdc: 'DC1' },
  users: { total: 60, system: 3, disabled: 5, neverExpire: 2, stale: 4, withSpn: 0, privileged: 2, truncated: false },
  computers: { total: 45, windowsClients: 43, windowsServers: 0, other: 2, disabled: 1, stale: 3, byOs: {}, legacyLaps: 0, windowsLaps: 0, truncated: false },
  groups: { total: 30, distribution: 2, empty: 1, maxDepth: 3, truncated: false },
  ous: 5, gpos: 2, gpoLinks: 2, bitlockerKeys: 0, fgpp: 0, sites: 1, subnets: 2, trusts: [], adcs: { cas: [], templates: 0 }, dnsZones: 2, unreadable: [], ...o,
})
const codes = (r: AdRawReport) => assessReport(r).findings.map((f) => f.code)

describe('chemin proposé', () => {
  it('Windows Server 2016 à 2022 (niveau 2016) : jonction (niveau 2016 partiel de Samba signalé), domaine neuf en option', () => {
    const a = assessReport(raw())
    expect(a.path).toBe('join'); expect(a.alternatives).toEqual(['new_domain']); expect(a.levelName).toBe('2016')
    expect(codes(raw())).toContain('level_2016'); expect(codes(raw())).not.toContain('passwords_reset')
  })
  it('jonction à un AD Microsoft : SYSVOL (DFS-R) à copier, retrait forcé du dernier contrôleur Windows, AD CS à retirer avant', () => {
    expect(codes(raw())).toEqual(expect.arrayContaining(['dfsr_sysvol', 'last_dc_forced']))
    expect(codes(raw({ adcs: { cas: ['CA1'], templates: 3 } }))).toContain('adcs_on_dc')
    expect(codes(raw({ source: 'samba' }))).not.toContain('dfsr_sysvol')
    expect(codes(raw({}, 10))).not.toContain('dfsr_sysvol')
  })
  it('niveau 2012 R2 ou plus ancien : jonction, sans réinitialisation des mots de passe', () => {
    expect(assessReport(raw({}, 6)).path).toBe('join'); expect(codes(raw({}, 6))).not.toContain('passwords_reset')
  })
  it('niveau 2025 : domaine neuf sans alternative', () => { const a = assessReport(raw({}, 10)); expect(a.path).toBe('new_domain'); expect(a.alternatives).toEqual([]); expect(a.levelName).toBe('2025') })
  it('le niveau le plus bas (domaine ou forêt) décide', () => { expect(assessReport(raw({ rootDse: { ...raw().rootDse, forestLevel: 6 } })).path).toBe('join') })
  it('source Samba : jonction', () => { expect(assessReport(raw({ source: 'samba' })).path).toBe('join') })
})

describe('constats', () => {
  it('Exchange bloque ; approbations, LAPS, BitLocker, stratégies de mot de passe, comptes de service et serveurs membres avertissent', () => {
    const r = raw({ exchangeSchema: 15334, trusts: [{ partner: 'autre.test', direction: 3 }], computers: { ...raw().computers, legacyLaps: 3, windowsLaps: 1, windowsServers: 2 }, bitlockerKeys: 4, fgpp: 1, users: { ...raw().users, withSpn: 2 } })
    const a = assessReport(r)
    expect(a.findings[0]).toMatchObject({ code: 'exchange', severity: 'blocker' })
    for (const c of ['trusts', 'laps', 'bitlocker', 'fgpp', 'service_accounts', 'member_servers']) expect(a.findings.find((f) => f.code === c)?.severity).toBe('warning')
    expect(a.findings.find((f) => f.code === 'laps')?.values?.n).toBe(4)
  })
  it('AD CS : information (remplacé par la PKI d\'Ipnoria)', () => { expect(assessReport(raw({ adcs: { cas: ['CORP-CA'], templates: 30 } })).findings.find((f) => f.code === 'adcs')?.severity).toBe('info') })
  it('GPO : à recréer en domaine neuf au-delà des deux stratégies par défaut ; simple information en jonction', () => {
    expect(assessReport(raw({ gpos: 7 }, 10)).findings.find((f) => f.code === 'gpos_recreate')?.severity).toBe('warning')
    expect(codes(raw({ gpos: 7 }, 6))).toContain('gpos'); expect(codes(raw({ gpos: 7 }, 6))).not.toContain('gpos_recreate')
  })
  it('lecture incomplète et listes tronquées signalées', () => {
    expect(codes(raw({ unreadable: ['clés BitLocker'] }))).toContain('unreadable')
    expect(codes(raw({ users: { ...raw().users, truncated: true } }))).toContain('truncated')
  })
  it('les bloquants passent avant les avertissements, puis les informations', () => {
    const sev = assessReport(raw({ exchangeSchema: 1, trusts: [{ partner: 'x', direction: 1 }] })).findings.map((f) => f.severity)
    expect([...sev].sort((a, b) => ['blocker', 'warning', 'info'].indexOf(a) - ['blocker', 'warning', 'info'].indexOf(b))).toEqual(sev)
  })
})

describe('vagues de bascule', () => {
  it('pilote de 10 % (au moins 2 postes), puis vagues de 10', () => {
    expect(assessReport(raw()).waves).toEqual({ clients: 42, pilot: 5, waves: 5, perWave: 10 })
    expect(assessReport(raw({ computers: { ...raw().computers, windowsClients: 3, disabled: 0 } })).waves).toEqual({ clients: 3, pilot: 2, waves: 2, perWave: 10 })
    expect(assessReport(raw({ computers: { ...raw().computers, windowsClients: 0, disabled: 0 } })).waves).toEqual({ clients: 0, pilot: 0, waves: 0, perWave: 10 })
  })
  it('seuls les postes Windows actifs comptent : un serveur ou une machine Linux désactivé ne retire aucun poste', () => {
    expect(assessReport(raw({ computers: { ...raw().computers, windowsClients: 3, activeClients: 3, disabled: 5 } })).waves.clients).toBe(3)
    expect(assessReport(raw({ computers: { ...raw().computers, windowsClients: 3, activeClients: 1, disabled: 2 } })).waves.clients).toBe(1)
  })
})

describe('profondeur d\'imbrication', () => {
  it('chaîne, branches et cycle', () => {
    expect(nestingDepth(new Map([['a', ['b', 'u1']], ['b', ['c']], ['c', ['u2']]]))).toBe(3)
    expect(nestingDepth(new Map([['a', ['b']], ['b', ['a']]]))).toBeGreaterThanOrEqual(1)   // un cycle ne boucle pas
    expect(nestingDepth(new Map())).toBe(0)
  })
})
