import { describe, expect, it } from 'vitest'
import { ancestors, dedupeBlocked, isRedundant, pruneCovered, stripWildcard } from '../server/utils/filterdedupe'
import { isDue } from '../server/utils/filter-lists'
import { renderRpz } from '../server/utils/render'

describe('dédoublonnage du filtrage DNS', () => {
  it('ancêtres et joker', () => {
    expect(ancestors('a.b.example.com')).toEqual(['b.example.com', 'example.com', 'com'])
    expect(stripWildcard('*.example.com')).toBe('example.com')
  })
  it('une seule référence par domaine ; un sous-domaine d’un domaine présent (ou d’un joker) est écarté', () => {
    const r = pruneCovered(['ads.example.com', '*.example.com', 'x.ads.example.com', 'example.com', 'autre.org', 'www.autre.org', 'tracker.net'])
    expect(r.kept).toEqual(['example.com', 'autre.org', 'tracker.net'])
    expect(r.duplicates).toBe(1)    // « *.example.com » et « example.com » : même entrée
    expect(r.covered).toBe(3)       // ads.example.com, x.ads.example.com, www.autre.org
  })
  it('l’ordre d’arrivée ne change pas le résultat', () => {
    const a = pruneCovered(['a.b.c.d.fr', 'c.d.fr', 'z.fr']).kept.sort(), b = pruneCovered(['z.fr', 'c.d.fr', 'a.b.c.d.fr']).kept.sort()
    expect(a).toEqual(['c.d.fr', 'z.fr']); expect(b).toEqual(a)
  })
  it('un domaine autorisé entre le parent bloqué et l’enfant garde l’enfant (le plus spécifique l’emporte)', () => {
    expect(dedupeBlocked(['a.com', 'x.a.com', 'x.ok.a.com'], ['ok.a.com']).sort()).toEqual(['a.com', 'x.ok.a.com'])
    expect(dedupeBlocked(['a.com', 'x.a.com', 'y.x.a.com'], []).sort()).toEqual(['a.com'])
    expect(dedupeBlocked(['ok.a.com', 'a.com'], ['ok.a.com'])).toEqual(['a.com'])   // un blocage exactement autorisé n’est jamais émis
  })
  it('une règle n’est pas ajoutée si un ancêtre la couvre, sauf exception plus spécifique entre les deux', () => {
    expect(isRedundant('x.a.com', new Set(['a.com']), new Set())).toBe(true)
    expect(isRedundant('x.ok.a.com', new Set(['a.com']), new Set(['ok.a.com']))).toBe(false)
    expect(isRedundant('b.org', new Set(['a.com']), new Set())).toBe(false)
  })
  it('la zone RPZ ne contient qu’une référence (domaine et joker) par domaine', () => {
    const z = renderRpz({ zone: 'rpz.test', serial: 1, action: 'nxdomain' }, ['a.com', 'x.a.com', 'a.com', '*.b.org', 'c.b.org'], [])
    const names = z.split('\n').filter((l) => l.includes(' IN CNAME .')).map((l) => l.split(' ')[0])
    expect(names).toEqual(['a.com', '*.a.com', 'b.org', '*.b.org'])
  })
})

describe('planification quotidienne', () => {
  const s = { enabled: true, hour: 3 }, at = (d: string) => new Date(d)
  it('désactivée : jamais', () => expect(isDue({ ...s, enabled: false }, null, at('2026-12-06T10:00:00'))).toBe(false))
  it('avant l’heure : non ; après : oui ; jamais exécutée : oui', () => {
    expect(isDue(s, null, at('2026-12-06T02:59:00'))).toBe(false)
    expect(isDue(s, null, at('2026-12-06T03:00:00'))).toBe(true)
  })
  it('une seule fois par jour civil, rattrapage le lendemain', () => {
    const last = { at: Math.floor(at('2026-12-06T03:01:00').getTime() / 1000) }
    expect(isDue(s, last, at('2026-12-06T18:00:00'))).toBe(false)
    expect(isDue(s, last, at('2026-12-07T03:00:00'))).toBe(true)
    expect(isDue(s, last, at('2026-12-07T02:00:00'))).toBe(false)
  })
})
