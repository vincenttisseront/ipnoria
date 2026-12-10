// Redémarrage d'un service de supervision de CE nœud. La console ne touche à aucune unité : elle dépose une demande que root (ddibuntu-service)
// revalide (liste fermée, unité choisie par root, service déjà actif laissé tel quel), puis publie un code de résultat que l'interface traduit.
import { promises as fs } from 'node:fs'
import { join } from 'node:path'
import { cfg } from './config'

/** Liste fermée, identique à celle de ddibuntu-service : l'heure, l'adresse de service (VRRP), le DNS et le DHCP. Base de données, etcd, Patroni et console n'y sont pas. */
export const RESTARTABLE = ['time', 'keepalived', 'dns', 'dhcp'] as const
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

export interface ServiceEvent { at: number; source: 'manual' | 'auto' | 'config'; name: string; code: string; detail: string[] }
/** Journal des actions sur les services (écrit par root) : valeurs assainies, 30 entrées au plus, la plus récente d'abord. */
export async function readServiceEvents(): Promise<ServiceEvent[]> {
  try {
    const j = JSON.parse(await fs.readFile(cfg().serviceEventsFile, 'utf8'))
    if (!Array.isArray(j)) return []
    return j.filter((e) => e && typeof e.at === 'number' && ['manual', 'auto', 'config'].includes(e.source))
      .map((e): ServiceEvent => ({ at: e.at, source: e.source, name: String(e.name ?? '').slice(0, 24), code: String(e.code ?? '').slice(0, 32),
        detail: Array.isArray(e.detail) ? e.detail.slice(0, 3).map((l: unknown) => String(l).slice(0, 160)) : [] }))
      .sort((a, b) => b.at - a.at).slice(0, 30)
  } catch { return [] }
}
/** Âge (secondes) d'une demande que root n'a pas encore reprise ; null s'il n'y en a pas. Au-delà d'une minute, l'unité .path de root ne la traite pas. */
export async function pendingAge(): Promise<number | null> {
  try { const st = await fs.lstat(join(cfg().generatedDir, '.service-request')); return Math.max(0, Math.floor((Date.now() - st.mtimeMs) / 1000)) } catch { return null }
}
/** Relance automatique : activée tant que le fichier de root ne dit pas « AUTO_RESTART=off ». */
export async function readAutoRestart(): Promise<boolean> {
  try { return !/^AUTO_RESTART="?off"?$/m.test(await fs.readFile(cfg().serviceAutoConf, 'utf8')) } catch { return true }
}
export async function depositAutoRequest(enabled: boolean): Promise<void> {
  await fs.writeFile(join(cfg().generatedDir, '.service-request'), JSON.stringify({ action: 'auto', enabled }) + '\n', { mode: 0o640 })
}
