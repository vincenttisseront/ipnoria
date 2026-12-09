// B4 — DNS du domaine hébergé : zone de renvoi gérée vers les contrôleurs réservés, exception DNSSEC limitée à ce domaine, aucune zone
// gérée quand une zone homonyme existe (dans la vue concernée), vues récursives seulement ; tout passe par le vrai named-checkconf.
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DNS_DEFAULTS, hostedZoneLine, renderNamedOptions, renderNamedZones, validateFiles } from '~~/server/utils/render'
import type { DnsSettings, ZoneRow } from '~~/server/utils/render'
import type { ViewInfo } from '~~/server/utils/views'

process.env.DDI_TEST_MODE = '1'
const zone = (o: Partial<ZoneRow>): ZoneRow => ({ name: 'example.com', type: 'primary', default_ttl: 3600, serial: 2026110901, soa_mname: null, soa_rname: null, soa_refresh: 3600, soa_retry: 600, soa_expire: 1209600, soa_minimum: 3600,
  masters: [], forwarders: [], allow_transfer: [], ddns_enabled: false, disabled: false, ...o })
const hosted: DnsSettings = { ...DNS_DEFAULTS, listenExclude: ['10.0.0.50', '10.0.0.51'], hostedDomain: { realm: 'corp.example.test', forwarders: ['10.0.0.50', '10.0.0.51'] } }
const view = (name: string, position: number, recursion: boolean): ViewInfo => ({ id: position, name, position, match_clients: [`10.${position}.0.0/16`], match_destinations: [], recursion })

describe('zone de renvoi du domaine hébergé', () => {
  it('renvoi vers tous les contrôleurs réservés ; exception DNSSEC pour ce seul domaine', () => {
    expect(renderNamedZones([], hosted)).toContain('zone "corp.example.test" { type forward; forward only; forwarders { 10.0.0.50; 10.0.0.51; }; };')
    const opts = renderNamedOptions(hosted, false)
    expect(opts).toContain('  validate-except { "corp.example.test"; };')
    expect(opts.match(/validate-except/g)).toHaveLength(1)
    expect(renderNamedOptions({ ...hosted, dnssecValidation: 'no' }, false)).not.toContain('validate-except')
  })
  it('aucun domaine réservé, nom invalide ou aucune adresse : rien', () => {
    for (const s of [DNS_DEFAULTS, { ...hosted, hostedDomain: { realm: 'corp example', forwarders: ['10.0.0.50'] } }, { ...hosted, hostedDomain: { realm: 'corp.example.test', forwarders: [] } },
      { ...hosted, hostedDomain: { realm: 'corp.example.test', forwarders: ['10.0.0.50; }; include "/etc/shadow'] } }]) {
      expect(renderNamedZones([], s)).not.toContain('type forward')
      expect(renderNamedOptions(s, false)).not.toContain('validate-except')
    }
  })
  it('zone homonyme gérée dans Ipnoria (même casse ou non, point final) : pas de zone gérée en double', () => {
    for (const name of ['corp.example.test', 'CORP.example.test.']) expect(hostedZoneLine([zone({ name })], hosted)).toBeNull()
    expect(hostedZoneLine([zone({ name: 'corp.example.test', disabled: true })], hosted)).not.toBeNull()
    expect(hostedZoneLine([zone({ name: 'example.test' })], hosted)).not.toBeNull()   // zone parente : le renvoi plus précis l'emporte
  })
  it('vues : dans chaque vue récursive seulement ; une zone homonyme ne masque que sa vue', () => {
    const out = renderNamedZones([zone({ name: 'corp.example.test', view: 'interne' } as any)], hosted, [view('interne', 1, true), view('invites', 2, true), view('externe', 3, false)])
    const blocks = out.split(/^view /m).slice(1)
    const fwd = (b: string) => b.includes('zone "corp.example.test" { type forward;')
    expect(blocks.map((b) => [b.split('"')[1], fwd(b)])).toEqual([['interne', false], ['invites', true], ['externe', false]])
  })
  it('configuration acceptée par named-checkconf (sans vue et avec vues)', async () => {
    const files = (zs: ZoneRow[], views: ViewInfo[]) => [
      { path: 'named.conf.options', kind: 'named' as const, mode: 0o644, content: renderNamedOptions(hosted, false) },
      { path: 'named.conf.zones', kind: 'named' as const, mode: 0o644, content: renderNamedZones(zs, hosted, views) },
    ]
    for (const [zs, vs] of [[[], []], [[], [view('interne', 1, true), view('externe', 2, false)]]] as const) {
      const r = await validateFiles(files([...zs], [...vs]))
      const c = r.find((x) => x.name === 'named-checkconf')
      if (c?.ok === null) return   // named-checkconf absent du banc
      expect(c?.ok, c?.output).toBe(true)
    }
  })
})

// ---- Chaîne réelle : la ligne rendue, chargée par un VRAI BIND, renvoie vers un VRAI Samba AD (tests/samba-lab.sh) ----
// Ignorée sans les prérequis du banc (root, samba, BIND, dig, hôte dc1.lab.test). Le BIND d'essai écoute 127.0.0.1:5353 (Samba garde le 53).
const LIVE = mkdtempSync(join(tmpdir(), 'ddi-samba-dns-')), LAB = join(LIVE, 'lab')
let lab = false, named: ChildProcess | null = null
const dig = (...a: string[]) => spawnSync('dig', ['+time=3', '+tries=1', '-p', '5353', '@127.0.0.1', ...a], { encoding: 'utf8' }).stdout
beforeAll(async () => {
  if (process.getuid?.() !== 0 || spawnSync('sh', ['-c', 'command -v named && command -v dig'], { encoding: 'utf8' }).status !== 0) return
  const l = spawnSync('bash', [join(resolve(__dirname, '../..'), 'tests/samba-lab.sh'), 'start', LAB], { encoding: 'utf8', timeout: 150000 })
  if (l.status !== 0) return
  const s: DnsSettings = { ...DNS_DEFAULTS, hostedDomain: { realm: 'lab.test', forwarders: ['127.0.0.1'] } }
  const zones = renderNamedZones([], s).split('\n').filter((x) => x.startsWith('zone '))
  const except = renderNamedOptions(s, false).split('\n').filter((x) => x.includes('validate-except'))
  writeFileSync(join(LIVE, 'named.conf'), [
    `options { directory "${LIVE}"; pid-file "${LIVE}/named.pid"; listen-on port 5353 { 127.0.0.1; }; listen-on-v6 { none; }; recursion yes; allow-query { any; };`,
    // le banc n'a pas d'accès DNSSEC réel : validation coupée ici, la ligne d'exception rendue est seulement chargée
    '  dnssec-validation no;', ...except, '};', 'controls { };', ...zones, ''].join('\n'))
  named = spawn('named', ['-c', join(LIVE, 'named.conf'), '-u', 'root', '-f'], { stdio: 'ignore' })
  for (let i = 0; i < 40 && !/status: NOERROR/.test(dig('lab.test', 'SOA')); i++) await new Promise((r) => setTimeout(r, 250))
  lab = true
}, 180000)
afterAll(() => { named?.kill('SIGTERM'); spawnSync('bash', [join(resolve(__dirname, '../..'), 'tests/samba-lab.sh'), 'stop', LAB]); rmSync(LIVE, { recursive: true, force: true }) })

describe('chaîne réelle BIND → Samba AD', () => {
  it('les postes qui interrogent le BIND trouvent les contrôleurs (SRV LDAP, Kerberos, site, nom du contrôleur)', (ctx) => {
    if (!lab) return ctx.skip()
    expect(dig('_ldap._tcp.dc._msdcs.lab.test', 'SRV', '+short')).toMatch(/^0 100 389 dc1\.lab\.test\.$/m)
    expect(dig('_kerberos._tcp.lab.test', 'SRV', '+short')).toMatch(/ 88 dc1\.lab\.test\.$/m)
    expect(dig('_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.lab.test', 'SRV', '+short')).toMatch(/ 389 dc1\.lab\.test\.$/m)
    expect(dig('dc1.lab.test', 'A', '+short').trim()).toMatch(/^\d+\.\d+\.\d+\.\d+$/)
    expect(readFileSync(join(LIVE, 'named.conf'), 'utf8')).toContain('validate-except { "lab.test"; };')
  })
})
