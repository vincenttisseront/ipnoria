// 0.28.1 — zone des listes de blocage lue par blocs : même contenu et mêmes empreintes que l'ancien rendu en mémoire, sans figer la console.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { atOnce, inSlices } from '../server/utils/coop'
import { parseBlocklist, parseSteps } from '../server/utils/blocklist'
import { dedupeBlocked, pruneCovered, pruneSteps, sortedPruner } from '../server/utils/filterdedupe'
import { deployFiles, depositedSum, fileSums, renderRpz, rpzHead, rpzLines, validateFiles } from '../server/utils/render'
import type { OutFile } from '../server/utils/render'
import { headOf, isLegacySum, sumLike } from '../server/utils/rpz-lists'

const TMP = mkdtempSync(join(tmpdir(), 'ddi-rpz-'))
beforeAll(() => { process.env.DDI_GENERATED_DIR = join(TMP, 'gen') })
afterAll(() => { delete process.env.DDI_GENERATED_DIR; rmSync(TMP, { recursive: true, force: true }) })

/** Même tri que PostgreSQL (REVERSED_ORDER) : domaine à l'envers, point classé en premier, comparaison par octet. */
const key = (d: string) => [...d].reverse().join('').replace(/\./g, '\x01')
const reversed = (l: string[]) => [...l].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0))
let seed = 7
const rnd = (n: number) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n }

describe('élagage d’une suite triée', () => {
  it('garde le domaine, pas ses sous-domaines ni ses doublons ; « a-b.fr » n’est pas un sous-domaine de « b.fr »', () => {
    const l = reversed(['b.fr', 'a.b.fr', 'x.a.b.fr', 'a-b.fr', 'c.a-b.fr', 'b.fr', 'ab.fr', 'fr.b.fr', 'b.fr.net'])
    expect(l.filter(sortedPruner()).sort()).toEqual(['a-b.fr', 'ab.fr', 'b.fr', 'b.fr.net'])
  })
  it('donne le même résultat que le calcul en mémoire, sur 200 jeux tirés au hasard', () => {
    const parts = ['a', 'b', 'ab', 'a-b', 'b-', '0', 'a0', '_x', 'zz', 'com', 'fr']
    for (let t = 0; t < 200; t++) {
      const set = Array.from({ length: 60 }, () => Array.from({ length: 2 + rnd(4) }, () => parts[rnd(parts.length)]).join('.'))
      expect(reversed(set).filter(sortedPruner()).sort()).toEqual(dedupeBlocked(set, []).sort())
    }
  })
})

describe('empreintes', () => {
  const opts = { zone: 'rpz.test', serial: 1798700000, action: 'nxdomain' as const }
  const put = (name: string, text: string) => { const p = join(TMP, name); writeFileSync(p, text); return p }
  it('ancien format : identique à celui des versions précédentes, quel que soit l’ordre du fichier', async () => {
    for (const n of [0, 1, 2, 5000]) for (const action of ['nxdomain', 'nodata', 'sinkhole'] as const) {
      const l = Array.from({ length: n }, (_, i) => `${['www.', '', '_x.', '0'][i % 4]}d${(i * 7919) % 5003}.example.com`)
      const text = renderRpz({ ...opts, action }, l, [])
      const p = put('ancien', text), other = put('ordre', rpzHead({ ...opts, serial: 42 }) + dedupeBlocked(l, []).reverse().map((d) => rpzLines({ ...opts, action })(d).join('\n') + '\n').join(''))
      expect(await sumLike(p, depositedSum('rpz', text))).toBe(depositedSum('rpz', text)); expect(await sumLike(other, '')).toBe(depositedSum('rpz', text))
    }
  })
  it('nouveau format : le numéro de série ne compte pas, un domaine de plus ou de moins compte', async () => {
    const of = async (serial: number, l: string[]) => sumLike(put('neuf', renderRpz({ ...opts, serial }, l, [])), 'b1:x')
    const a = await of(1, ['a.example', 'b.example'])
    expect(a).toMatch(/^b1:[0-9a-f]{64}$/); expect(isLegacySum(a)).toBe(false); expect(isLegacySum(a.slice(3))).toBe(true); expect(isLegacySum(undefined)).toBe(false)
    expect(await of(2, ['a.example', 'b.example'])).toBe(a); expect(await of(1, ['a.example'])).not.toBe(a); expect(await of(1, [])).not.toBe(a)
  })
  it('en-tête incomplet ou fichier absent : une erreur, jamais une empreinte', async () => {
    await expect(sumLike(put('court', '$ORIGIN x.\n$TTL 1\n'), 'b1:')).rejects.toThrow(/en-tête/); await expect(sumLike(put('court', '$ORIGIN x.\n'), '')).rejects.toThrow(/en-tête/); await expect(sumLike(join(TMP, 'absent'), 'b1:')).rejects.toThrow()
    expect(await headOf(put('t', renderRpz(opts, ['a.example'], [])))).toBe(rpzHead(opts))
  })
})

describe('fichier trop gros pour la mémoire', () => {
  const src = () => { const p = join(TMP, 'zone'); writeFileSync(p, renderRpz({ zone: 'rpz.test', serial: 5, action: 'nxdomain' }, ['a.example', 'b.example'], [])); return p }
  const big = (path: string, file?: string): OutFile => ({ path, content: rpzHead({ zone: 'rpz.test', serial: 5, action: 'nxdomain' }), mode: 0o644, kind: 'rpz', big: { sum: 'b1:abc', lines: 8, ...(file ? { file } : {}) } })
  it('déposé et contrôlé depuis le disque ; son empreinte est celle déjà calculée ; le même fichier pour deux vues est contrôlé une fois', async () => {
    const f = [big('zones/db.rpz-a', src()), big('zones/db.rpz-b', src())], target = join(TMP, 'depot')
    expect(await deployFiles(f, target)).toEqual({ 'zones/db.rpz-a': 'b1:abc', 'zones/db.rpz-b': 'b1:abc' }); expect(fileSums(f, target)).toEqual({ 'zones/db.rpz-a': 'b1:abc', 'zones/db.rpz-b': 'b1:abc' })
    expect(await sumLike(join(target, 'zones/db.rpz-b'), 'b1:')).toBe(await sumLike(src(), 'b1:'))
    expect(await validateFiles(f)).toHaveLength(1)
  })
  it('sans contenu écrit, il ne peut être ni déposé ni validé', async () => {
    await expect(deployFiles([big('zones/db.rpz')], join(TMP, 'depot2'))).rejects.toThrow(/non écrit/); await expect(validateFiles([big('zones/db.rpz')])).rejects.toThrow(/non écrit/)
  })
})

describe('calculs longs par tranches', () => {
  it('même résultat que d’une traite, fins de ligne Windows et dernière ligne sans retour comprises', async () => {
    const t = '# c\r\n0.0.0.0 a.example.com\r\n||b.example.com^\r\nx.a.example.com\n\n*.c.example.com\nBAD DOMAIN\nd.example.com'
    expect(await inSlices(parseSteps(t, 'domains'))).toEqual(parseBlocklist(t, 'domains')); expect(parseBlocklist(t, 'domains').domains).toEqual(['a.example.com', 'b.example.com', 'x.a.example.com', 'c.example.com', 'd.example.com'])
    expect(await inSlices(pruneSteps(['b.fr', 'a.b.fr', 'b.fr']))).toEqual(pruneCovered(['b.fr', 'a.b.fr', 'b.fr'])); expect(parseBlocklist('', 'domains')).toEqual({ domains: [], skipped: 0 })
  })
  it('les autres traitements passent pendant une grande liste', async () => {
    const t = Array.from({ length: 300_000 }, (_, i) => `d${i}.example${i % 97}.com`).join('\n')
    let ticks = 0; const iv = setInterval(() => { ticks++ }, 5)
    const r = await inSlices(parseSteps(t, 'domains')); clearInterval(iv)
    expect(r.domains).toHaveLength(300_000); expect(ticks).toBeGreaterThan(5)
  })
  it('une erreur du calcul est rendue à l’appelant', async () => { await expect(inSlices((function* () { yield; throw new Error('non') })())).rejects.toThrow('non'); expect(atOnce((function* () { yield; return 3 })())).toBe(3) })
})
