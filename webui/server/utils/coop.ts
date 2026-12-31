// Calculs longs sans figer la console : elle n'a qu'un seul fil d'exécution, donc un calcul de deux secondes bloque toutes les pages de tout le monde.
// Le calcul est écrit en générateur ; il rend la main (« yield ») souvent, et les requêtes en attente passent entre deux tranches.

/** Exécute le calcul par tranches de quelques millisecondes. */
export async function inSlices<T>(work: Generator<unknown, T>, sliceMs = 12): Promise<T> {
  for (;;) {
    const end = performance.now() + sliceMs
    do { const r = work.next(); if (r.done) return r.value } while (performance.now() < end)
    await new Promise((r) => setImmediate(r))
  }
}
/** Exécute le même calcul d'une traite (petites entrées, tests). */
export function atOnce<T>(work: Generator<unknown, T>): T {
  for (;;) { const r = work.next(); if (r.done) return r.value }
}
