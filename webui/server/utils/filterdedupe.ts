// Dédoublonnage du filtrage DNS. Une entrée « d » (ou le joker « *.d ») bloque d ET tous ses sous-domaines : c'est ce que produit la zone RPZ
// (« d » et « *.d »). Un sous-domaine d'une entrée déjà présente n'apporte donc rien et n'est pas conservé.
import { atOnce } from './coop'

/** Ancêtres stricts d'un domaine, du plus proche au plus lointain : « a.b.example.com » → b.example.com, example.com, com. */
export function ancestors(d: string): string[] {
  const out: string[] = []
  for (let i = d.indexOf('.'); i >= 0; i = d.indexOf('.', i + 1)) out.push(d.slice(i + 1))
  return out
}
/** Écriture canonique d'une entrée : « *.d » et « d » désignent la même chose. */
export const stripWildcard = (d: string): string => d.replace(/^\*\./, '')

/** Garde une seule référence par domaine et retire tout domaine déjà couvert par un ancêtre de la liste. Ordre d'entrée conservé. */
export interface Pruned { kept: string[]; covered: number; duplicates: number }
export const pruneCovered = (domains: Iterable<string>): Pruned => atOnce(pruneSteps(domains))
/** Même calcul, à exécuter par tranches (voir coop.ts). */
export function* pruneSteps(domains: Iterable<string>): Generator<undefined, Pruned> {
  const all = new Set<string>()
  let duplicates = 0, n = 0
  const list: string[] = [], kept: string[] = []
  for (const raw of domains) { if (++n % 500 === 0) yield; const d = stripWildcard(raw); if (all.has(d)) { duplicates++; continue } all.add(d); list.push(d) }
  for (const d of list) { if (++n % 500 === 0) yield; if (!ancestors(d).some((a) => all.has(a))) kept.push(d) }
  return { kept, covered: list.length - kept.length, duplicates }
}

/**
 * Même élagage pour une suite trop longue pour tenir en mémoire, lue dans l'ordre de `REVERSED_ORDER` : les sous-domaines d'un domaine le suivent
 * immédiatement, il suffit donc de se souvenir du dernier domaine gardé. Rend « vrai » pour un domaine à garder.
 */
export function sortedPruner(): (d: string) => boolean {
  let last = '', under = ''
  return (d) => {
    if (last && (d === last || d.endsWith(under))) return false
    last = d; under = `.${d}`
    return true
  }
}
/** Tri SQL correspondant : domaine lu de droite à gauche, le point classé avant tout autre caractère (sinon « a-b.fr » s'intercalerait entre « b.fr » et « a.b.fr »). */
export const REVERSED_ORDER = `translate(reverse(domain), '.', chr(1)) collate "C"`

/**
 * Un blocage « b » est redondant si un ancêtre « a » est déjà bloqué, sauf si un domaine autorisé se trouve entre les deux :
 * « a.com » bloqué, « ok.a.com » autorisé, « x.ok.a.com » bloqué doit rester (le plus spécifique l'emporte).
 */
export function dedupeBlocked(blocked: Iterable<string>, allowed: Iterable<string>): string[] {
  const allow = new Set([...allowed].map(stripWildcard))
  const block = new Set([...blocked].map(stripWildcard))
  const out: string[] = []
  for (const b of block) {
    if (allow.has(b)) continue
    const anc = ancestors(b)
    const covered = anc.some((a, i) => block.has(a) && !anc.slice(0, i).some((m) => allow.has(m)))
    if (!covered) out.push(b)
  }
  return out
}

/** Ajouter « domain » avec cette action serait-il inutile ? `same` : ancêtres déjà présents avec la même action ; `opposite` : avec l'action contraire. */
export function isRedundant(domain: string, same: ReadonlySet<string>, opposite: ReadonlySet<string>): boolean {
  const anc = ancestors(domain)
  return anc.some((a, i) => same.has(a) && !anc.slice(0, i).some((m) => opposite.has(m)))
}
