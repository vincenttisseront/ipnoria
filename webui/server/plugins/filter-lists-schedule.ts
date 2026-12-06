// Mise à jour quotidienne des listes de blocage (si l'administrateur l'a activée). Vérification chaque minute ; primaire uniquement.
import { inRecovery, isSchemaReady } from '../utils/db'
import { getAutoUpdate, getLastAuto, isDue, runAutoUpdate } from '../utils/filter-lists'

export default defineNitroPlugin(() => {
  if (process.env.DDI_FILTER_UPDATE_MS === '0') return
  let busy = false
  const tick = async () => {
    if (busy || !isSchemaReady()) return
    busy = true
    try {
      if (await inRecovery()) return
      if (isDue(await getAutoUpdate(), await getLastAuto(), new Date())) await runAutoUpdate()
    } catch (e: any) { console.error('[filter-lists]', e?.message ?? e) } finally { busy = false }
  }
  setTimeout(tick, 60_000).unref()
  setInterval(tick, Number(process.env.DDI_FILTER_UPDATE_MS) || 60_000).unref()
})
