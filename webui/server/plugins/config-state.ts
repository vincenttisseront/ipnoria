// Au démarrage : la configuration est comparée au dernier déploiement avant que quelqu'un ouvre une page. Après une mise à jour d'Ipnoria, la zone des listes de
// blocage est relue une fois (par blocs, sans figer la console) ; ensuite son empreinte est connue. DDI_CONFIG_WARMUP_MS=0 : désactivé.
import { isSchemaReady } from '../utils/db'
import { configStateFast } from '../utils/apply'

export default defineNitroPlugin(() => {
  const every = process.env.DDI_CONFIG_WARMUP_MS === undefined ? 1000 : Number(process.env.DDI_CONFIG_WARMUP_MS)
  if (!(every > 0)) return
  let tries = 0
  const t = setInterval(async () => {
    if (!isSchemaReady() && ++tries < 300) return
    clearInterval(t)
    try { await configStateFast() } catch (e: any) { console.error('[config-state]', e?.message ?? e) }
  }, every)
  t.unref()
})
