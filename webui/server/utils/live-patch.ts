// Application en direct : retouches PURES des fichiers déjà déployés (aucun accès à la base ni au disque).
// On ne repart jamais d'un rendu complet de la base : il publierait aussi ce que quelqu'un d'autre est en train de préparer.
import { keaReservations } from './render'
import type { KeaScope } from './render'

export interface KeaPatch { content: string; changed: number[]; missing: number[] }
/** Remplace les réservations des seules étendues données dans la configuration Kea déployée ; « missing » : étendue pas encore déployée. */
export function patchKeaReservations(deployed: string, scopes: Map<number, KeaScope['reservations']>): KeaPatch {
  const conf = JSON.parse(deployed)
  const subnets = (conf?.Dhcp4?.subnet4 ?? []) as Array<{ id: number; reservations?: unknown[] }>
  const changed: number[] = [], missing: number[] = []
  for (const [id, list] of scopes) {
    const sn = subnets.find((x) => x.id === id)
    if (!sn) { missing.push(id); continue }
    const next = keaReservations(list)
    if (JSON.stringify(sn.reservations ?? []) === JSON.stringify(next)) continue
    sn.reservations = next
    changed.push(id)
  }
  return { content: changed.length ? JSON.stringify(conf, null, 2) + '\n' : deployed, changed, missing }
}

const SOA_SERIAL = /^(@ IN SOA \S+ \S+ \( )(\d+)( )/
const HEAD = 3   // $ORIGIN, $TTL, SOA : les trois premières lignes de tout fichier de zone produit par renderZone
const parts = (text: string) => { const l = text.split('\n').filter(Boolean); return { head: l.slice(0, HEAD), body: l.slice(HEAD) } }
export const zoneSerial = (text: string): number => Number(SOA_SERIAL.exec(text.split('\n')[HEAD - 1] ?? '')?.[2] ?? 0)
const withSerial = (head: string[], serial: number) => head.map((l) => l.replace(SOA_SERIAL, (_m, a, _n, b) => `${a}${serial}${b}`))

export interface ZonePatch { content: string; changed: boolean; complete: boolean }
/**
 * Fichier de zone à publier : le fichier déployé, plus les lignes ajoutées et moins les lignes retirées par CETTE modification.
 * « full » est le rendu de la base ; « complete » : la modification était la seule en attente, la zone n'a plus rien « à déployer ».
 */
export function patchZone(deployed: string, full: string, add: Iterable<string>, del: Iterable<string>, serial: number): ZonePatch {
  const was = parts(deployed), now = parts(full)
  const wasSet = new Set(was.body), nowSet = new Set(now.body)
  // seulement ce qui diffère réellement : une ligne retirée puis recréée depuis, ou déjà publiée, ne change rien
  const plus = [...new Set(add)].filter((l) => nowSet.has(l) && !wasSet.has(l)), minus = new Set([...del].filter((l) => wasSet.has(l) && !nowSet.has(l)))
  const sameHead = withSerial(was.head, 0).join('\n') === withSerial(now.head, 0).join('\n')
  const complete = sameHead && now.body.filter((l) => !wasSet.has(l)).length === plus.length && was.body.filter((l) => !nowSet.has(l)).length === minus.size
  if (!plus.length && !minus.size) return { content: deployed, changed: false, complete }
  if (complete) return { content: [...withSerial(now.head, serial), ...now.body].join('\n') + '\n', changed: true, complete }
  return { content: [...withSerial(was.head, serial), ...was.body.filter((l) => !minus.has(l)), ...plus].join('\n') + '\n', changed: true, complete }
}
