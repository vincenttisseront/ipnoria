// Redémarrage d'un service arrêté de CE nœud (heure, adresse de service). Le dépôt d'une demande pour root n'écrit rien en base :
// la route est donc admise aussi sur un nœud secondaire, qui est souvent celui dont le service est en défaut (voir REPLICA_WRITABLE).
import { z } from 'zod'
import { audit, fail, route } from '../utils/router'
import { readLocalHealth } from '../utils/health'
import { canRestart, depositServiceRequest, isRestartable, serviceRequestPending } from '../utils/services'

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

export const registered = true
