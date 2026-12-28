// 0.28.0 — application en direct : retouches des fichiers déployés (logique pure) et état annoncé.
import { describe, expect, it } from 'vitest'
import { patchKeaReservations, patchZone, zoneSerial } from '../server/utils/live-patch'
import { recordLine, renderZone } from '../server/utils/dns'
import { KEA_DEFAULTS, renderKea } from '../server/utils/render'
import { summary } from '../server/utils/live'

const Z = { name: 'lab.test', default_ttl: 3600, serial: 5, soa_mname: null, soa_rname: null, soa_refresh: 1, soa_retry: 2, soa_expire: 3, soa_minimum: 4 }
const R = (name: string, type: string, rdata: string, ttl: number | null = null) => ({ name, type, rdata, ttl })
const base = [R('@', 'NS', 'ns1.lab.test.'), R('ns1', 'A', '10.0.0.1'), R('txt', 'TXT', 'a;b "c"')]
const dep = renderZone(Z, base)

describe('zone', () => {
  const web = R('web', 'A', '10.0.0.5'), autre = R('autre', 'A', '10.0.0.6')
  it('seule modification en attente : le fichier publié est exactement le rendu de la base', () => {
    const full = renderZone({ ...Z, serial: 9 }, [...base, web]), p = patchZone(dep, full, [recordLine(web)], [], 9)
    expect(p).toEqual({ content: full, changed: true, complete: true }); expect(zoneSerial(p.content)).toBe(9)
  })
  it('autre enregistrement en attente : il n\'est pas publié et la zone reste incomplète', () => {
    const p = patchZone(dep, renderZone({ ...Z, serial: 9 }, [...base, web, autre]), [recordLine(web)], [], 9)
    expect(p.complete).toBe(false); expect(p.content).toContain('\nweb IN A 10.0.0.5\n'); expect(p.content).not.toContain('autre'); expect(zoneSerial(p.content)).toBe(9)
  })
  it('suppression en attente de quelqu\'un d\'autre : l\'enregistrement reste servi ; réglage SOA ou TTL en attente : l\'en-tête déployé reste', () => {
    const p = patchZone(dep, renderZone({ ...Z, serial: 9, soa_refresh: 77, default_ttl: 60 }, [base[0]!, base[1]!, web]), [recordLine(web)], [], 9)
    expect(p.complete).toBe(false); expect(p.content).toContain('txt IN TXT'); expect(p.content).toContain('$TTL 3600'); expect(p.content).not.toContain('77'); expect(zoneSerial(p.content)).toBe(9)
  })
  it('retrait ; ligne recréée depuis ou déjà publiée : rien à faire', () => {
    const had = renderZone(Z, [...base, web])
    expect(patchZone(had, renderZone({ ...Z, serial: 9 }, base), [], [recordLine(web)], 9)).toMatchObject({ changed: true, complete: true })
    expect(patchZone(had, renderZone({ ...Z, serial: 9 }, [...base, web]), [recordLine(web)], [recordLine(web)], 9)).toEqual({ content: had, changed: false, complete: true })
    expect(patchZone(dep, renderZone({ ...Z, serial: 9 }, [...base, autre]), [], [recordLine(web)], 9)).toEqual({ content: dep, changed: false, complete: false })
  })
})

describe('Kea', () => {
  const scope = (id: number, cidr: string, reservations: any[] = []) => ({ id, cidr, enabled: true, leaseTime: 600, options: {}, pools: [], reservations })
  const conf = renderKea(KEA_DEFAULTS, [scope(1, '10.0.0.0/24'), scope(2, '10.1.0.0/24', [{ mac: '02:00:00:00:00:09', ip: '10.1.0.9', hostname: null }])])
  const r = [{ mac: '02:00:00:00:00:01', ip: '10.0.0.9', hostname: 'pc' }]
  it('même fichier qu\'un rendu complet ; les autres étendues ne bougent pas', () => {
    const p = patchKeaReservations(conf, new Map([[1, r]]))
    expect(p.content).toBe(renderKea(KEA_DEFAULTS, [scope(1, '10.0.0.0/24', r), scope(2, '10.1.0.0/24', [{ mac: '02:00:00:00:00:09', ip: '10.1.0.9', hostname: null }])])); expect(p).toMatchObject({ changed: [1], missing: [] })
  })
  it('étendue absente de la configuration déployée, réservations identiques', () => {
    expect(patchKeaReservations(conf, new Map([[7, r], [1, []]]))).toEqual({ content: conf, changed: [], missing: [7] })
  })
})

describe('état annoncé', () => {
  const p = (...s: string[]) => s.map((state) => ({ part: 'dns', target: 'dns:1', state }) as any)
  it('« appliqué » seulement si tout l\'est et que root l\'a confirmé', () => {
    expect(summary(p('applied', 'unchanged'), true)).toBe('applied'); expect(summary(p('applied'), false)).toBe('unconfirmed'); expect(summary(p('unchanged'), true)).toBe('none')
    expect(summary(p('applied', 'pending'), true)).toBe('partial'); expect(summary(p('pending'), true)).toBe('pending'); expect(summary(p('failed', 'pending'), true)).toBe('failed'); expect(summary(p('failed', 'applied'), true)).toBe('partial')
  })
})
