// Redémarrage d'un service arrêté de CE nœud (heure, adresse de service). Le dépôt d'une demande pour root n'écrit rien en base :
// la route est donc admise aussi sur un nœud secondaire, qui est souvent celui dont le service est en défaut (voir REPLICA_WRITABLE).
import { z } from 'zod'
import { audit, fail, route } from '../utils/router'
import { readLocalHealth } from '../utils/health'
import { canRestart, depositAutoRequest, depositServiceRequest, isRestartable, pendingAge, readAutoRestart, readServiceEvents, serviceRequestPending } from '../utils/services'

route('POST', '/system/services/restart', 'admin', async (c) => {
  const b = await c.body(z.object({ name: z.string().trim().min(1).max(32) }).strict())
  if (!isRestartable(b.name)) fail(400, 'service_not_restartable')
  const sv = (await readLocalHealth())?.services.find((x) => x.name === b.name)
  if (!sv || sv.state === 'absent') fail(409, 'service_absent')
  if (!canRestart(sv)) fail(409, 'service_running')
  if (await serviceRequestPending()) fail(409, 'request_pending')
  const r = await depositServiceRequest(b.name)
  await audit(c, 'service.restart', 'service', b.name, { state: sv.state })
  return { accepted: true, requestedAt: r.requestedAt }
})

// Journal des actions (manuelles et automatiques) de CE nœud, avec la cause donnée par systemd ; « stuck » : une demande n'est pas reprise par root.
route('GET', '/system/services/events', 'admin', async () => {
  const age = await pendingAge()
  return { events: await readServiceEvents(), auto: await readAutoRestart(), stuck: age !== null && age > 60 }
})
route('PUT', '/system/services/auto', 'admin', async (c) => {
  const b = await c.body(z.object({ enabled: z.boolean() }).strict())
  if (await serviceRequestPending()) fail(409, 'request_pending')
  await depositAutoRequest(b.enabled)
  await audit(c, 'service.auto', 'service', 'auto', { enabled: b.enabled })
  return { accepted: true, enabled: b.enabled }
})

export const registered = true
