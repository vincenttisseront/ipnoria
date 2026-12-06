import { inRecovery, isSchemaReady } from './db'

/** Tâche périodique d'un plugin : jamais deux passages en même temps, ni avant le schéma, ni sur un secondaire (base en lecture seule). `MS=0` la désactive (tests). */
export function startPeriodic(name: string, envMs: string, firstMs: number, job: () => Promise<void>): void {
  if (process.env[envMs] === '0') return
  let busy = false
  const tick = async () => {
    if (busy || !isSchemaReady()) return
    busy = true
    try {
      if (await inRecovery()) return
      await job()
    } catch (e: any) { console.error(`[${name}]`, e?.message ?? e) } finally { busy = false }
  }
  setTimeout(tick, firstMs).unref()
  setInterval(tick, Number(process.env[envMs]) || 60_000).unref()
}
