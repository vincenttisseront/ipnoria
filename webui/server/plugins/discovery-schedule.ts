// Lance la découverte planifiée quand elle est due (vérification chaque minute ; primaire uniquement, la base des secondaires est en lecture seule).
import { startPeriodic } from '../utils/periodic'
import { applyGhosting, getLastRun, getSchedule, isDue, runScheduled } from '../utils/discovery-schedule'

export default defineNitroPlugin(() => {
  startPeriodic('discovery-schedule', 'DDI_DISCOVERY_SCHEDULE_MS', 30_000, async () => {
    const s = await getSchedule()
    if (isDue(s, await getLastRun(), Math.floor(Date.now() / 1000))) await runScheduled(s)
    if (s.autoGhost) await applyGhosting(s.ghostDays)   // à chaque minute : peu coûteux, et un changement de réglage s'applique sans attendre le prochain scan
  })
})
