// Redémarrage d'un service de supervision de CE nœud. La console ne touche à aucune unité : elle dépose une demande que root (ddibuntu-service)
// revalide (liste fermée, unité choisie par root, service déjà actif laissé tel quel), puis publie un code de résultat que l'interface traduit.
import { promises as fs } from 'node:fs'
import { join } from 'node:path'
import { cfg } from './config'

/** Liste fermée, identique à celle de ddibuntu-service : le service de l'heure et l'adresse de service (VRRP). Les services critiques n'y sont pas. */
export const RESTARTABLE = ['time', 'keepalived'] as const
export type RestartableService = (typeof RESTARTABLE)[number]
export const isRestartable = (name: string): name is RestartableService => (RESTARTABLE as readonly string[]).includes(name)

const BUSY = new Set(['active', 'activating', 'reloading', 'deactivating', 'absent'])
/** Proposé seulement pour un service de la liste, attendu sur ce nœud, ni actif ni en cours de changement d'état, ni absent. */
export const canRestart = (s: { name: string; state: string; expected: boolean }): boolean => isRestartable(s.name) && s.expected && !BUSY.has(s.state)

export type ServiceResultCode = 'restarted' | 'already_active' | 'failed' | 'absent' | 'invalid'
export interface ServiceResult { at: number; name: string; ok: boolean; code: ServiceResultCode }
const CODES = new Set<string>(['restarted', 'already_active', 'failed', 'absent', 'invalid'])

export async function readServiceResult(): Promise<ServiceResult | null> {
  try {
    const j = JSON.parse(await fs.readFile(cfg().serviceResultFile, 'utf8'))
    if (typeof j?.at !== 'number' || !CODES.has(j.code)) return null
    return { at: j.at, name: String(j.name ?? '').slice(0, 24), ok: j.ok === true, code: j.code }
  } catch { return null }
}
export async function serviceRequestPending(): Promise<boolean> {
  try { await fs.lstat(join(cfg().generatedDir, '.service-request')); return true } catch { return false }
}
export async function depositServiceRequest(name: RestartableService): Promise<{ requestedAt: number }> {
  const requestedAt = Math.floor(Date.now() / 1000)
  await fs.writeFile(join(cfg().generatedDir, '.service-request'), JSON.stringify({ action: 'restart', name }) + '\n', { mode: 0o640 })
  return { requestedAt }
}
