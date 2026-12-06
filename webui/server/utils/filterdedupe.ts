// Dédoublonnage du filtrage DNS. Une entrée « d » (ou le joker « *.d ») bloque d ET tous ses sous-domaines : c'est ce que produit la zone RPZ
// (« d » et « *.d »). Un sous-domaine d'une entrée déjà présente n'apporte donc rien et n'est pas conservé.

/** Ancêtres stricts d'un domaine, du plus proche au plus lointain : « a.b.example.com » → b.example.com, example.com, com. */
export function ancestors(d: string): string[] {
  const out: string[] = []
  for (let i = d.indexOf('.'); i >= 0; i = d.indexOf('.', i + 1)) out.push(d.slice(i + 1))
  return out
}
/** Écriture canonique d'une entrée : « *.d » et « d » désignent la même chose. */
export const stripWildcard = (d: string): string => d.replace(/^\*\./, '')

/** Garde une seule référence par domaine et retire tout domaine déjà couvert par un ancêtre de la liste. Ordre d'entrée conservé. */
export function pruneCovered(domains: Iterable<string>): { kept: string[]; covered: number; duplicates: number } {
  const all = new Set<string>()
  let duplicates = 0
  const list: string[] = []
  for (const raw of domains) { const d = stripWildcard(raw); if (all.has(d)) { duplicates++; continue } all.add(d); list.push(d) }
  const kept = list.filter((d) => !ancestors(d).some((a) => all.has(a)))
  return { kept, covered: list.length - kept.length, duplicates }
}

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
