// Mise à jour quotidienne des listes de blocage (si l'administrateur l'a activée).
import { startPeriodic } from '../utils/periodic'
import { getAutoUpdate, getLastAuto, isDue, runAutoUpdate } from '../utils/filter-lists'

export default defineNitroPlugin(() => {
  startPeriodic('filter-lists', 'DDI_FILTER_UPDATE_MS', 60_000, async () => {
    if (isDue(await getAutoUpdate(), await getLastAuto(), new Date())) await runAutoUpdate()
  })
})
