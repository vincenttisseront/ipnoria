// Santé d'un nœud, collectée par root (ddibuntu-health) : services, base, disques, certificats, heure, charge. Lecture seule, aucun secret.
// Le fichier local sert à la console de ce nœud ; celui des AUTRES nœuds (arbitre compris) arrive par etcd, relayé dans l'état du cluster.
import { promises as fs } from 'node:fs'
import { cfg } from './config'

export interface ServiceHealth { name: string; state: string; expected: boolean }
export interface DiskHealth { mount: string; sizeBytes: number; availBytes: number }
export interface CertHealth { name: string; notAfter: number }
export interface NodeHealth {
  at: number; ageSeconds: number; stale: boolean
  node: string; cluster: string | null; role: string; hostname: string
  uptimeSeconds: number; load1: number; memory: { totalKb: number; availKb: number }
  services: ServiceHealth[]; postgres: boolean | null; disks: DiskHealth[]; certs: CertHealth[]; timeSynced: boolean | null
  /** contrôleur de domaine hébergé sur ce nœud (module Samba AD), sans secret ; null = aucun */
  samba: SambaHealth | null
}
export interface SambaHealth {
  dc: string; realm: string; active: boolean; statusAt: number; peers: number
  replication: { ok: boolean; failing: number; partitions: number } | null
  ntp: { chrony: boolean; configured: boolean; signd: boolean; listening: boolean } | null
  cveFixed: boolean | null; version: string; cveMin: string
  sysvol: { state: string; at: number; count: number; names: string[]; message: string } | null
  /** B3c : rôles qui suivent le maître du cluster (null = suivi arrêté) */
  roles: { state: string; at: number; waiting: number; message: string } | null
}
const ROLES_STATES = new Set(['held', 'ok', 'replica', 'settling', 'stopped', 'blocked', 'holder_down', 'error'])
const SYSVOL_STATES = new Set(['source', 'uptodate', 'copied', 'conflict', 'disabled', 'error'])
function parseSambaHealth(s: any): SambaHealth | null {
  if (!s || typeof s !== 'object') return null
  const b = (v: unknown) => v === true
  const r = s.replication && typeof s.replication === 'object' ? s.replication : null, n = s.ntp && typeof s.ntp === 'object' ? s.ntp : null
  const v = s.sysvol && typeof s.sysvol === 'object' && SYSVOL_STATES.has(s.sysvol.state) ? s.sysvol : null
  const ro = s.roles && typeof s.roles === 'object' && ROLES_STATES.has(s.roles.state) ? s.roles : null
  return { dc: str(s.dc, 15), realm: str(s.realm, 253), active: b(s.active), statusAt: Math.max(0, nint(s.statusAt)), peers: Math.max(0, Math.min(64, nint(s.peers))),
    replication: r ? { ok: b(r.ok), failing: Math.max(0, Math.min(64, nint(r.failing))), partitions: Math.max(0, Math.min(64, nint(r.partitions))) } : null,
    ntp: n ? { chrony: b(n.chrony), configured: b(n.configured), signd: b(n.signd), listening: b(n.listening) } : null,
    cveFixed: tri(s.cveFixed), version: str(s.version, 64), cveMin: str(s.cveMin, 64),
    sysvol: v ? { state: v.state, at: Math.max(0, nint(v.at)), count: Math.max(0, nint(v.count)), names: (Array.isArray(v.names) ? v.names : []).filter((x: unknown) => typeof x === 'string').slice(0, 3).map((x: string) => str(x, 60)), message: str(v.message, 160) } : null,
    roles: ro ? { state: ro.state, at: Math.max(0, nint(ro.at)), waiting: Math.max(0, Math.min(7, nint(ro.waiting))), message: str(ro.message, 160) } : null }
}

export const HEALTH_MAX_AGE_SECONDS = 180   // publiée chaque minute : au-delà de trois minutes, le nœud est considéré silencieux
const str = (v: unknown, max = 128) => (typeof v === 'string' ? v.slice(0, max) : '')
const nint = (v: unknown, d = 0) => (typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : d)
const NAME_RE = /^[a-z0-9-]{1,32}$/, STATE_RE = /^[a-z-]{3,20}$/
const tri = (v: unknown): boolean | null => (v === true ? true : v === false ? false : null)

// Champs connus et bornés uniquement ; un objet mal formé est ignoré.
export function parseNodeHealth(j: any, nowSec = Date.now() / 1000): NodeHealth | null {
  if (!j || typeof j !== 'object' || typeof j.node !== 'string' || !/^[a-z0-9-]{1,31}$/.test(j.node)) return null
  const at = nint(j.at)
  const age = Math.max(0, Math.round(nowSec - at))
  const arr = (v: unknown, n: number): any[] => (Array.isArray(v) ? v.slice(0, n) : [])
  return {
    at, ageSeconds: age, stale: age > HEALTH_MAX_AGE_SECONDS,
    node: j.node, cluster: typeof j.cluster === 'string' && j.cluster ? str(j.cluster, 63) : null,
    role: ['data', 'witness', 'standalone'].includes(j.role) ? j.role : 'standalone', hostname: str(j.hostname, 63),
    uptimeSeconds: Math.max(0, nint(j.uptimeSeconds)), load1: typeof j.load1 === 'number' && Number.isFinite(j.load1) ? Math.max(0, j.load1) : 0,
    memory: { totalKb: Math.max(0, nint(j.memory?.totalKb)), availKb: Math.max(0, nint(j.memory?.availKb)) },
    services: arr(j.services, 32).filter((s) => s && NAME_RE.test(s.name ?? '') && STATE_RE.test(s.state ?? '')).map((s) => ({ name: s.name, state: s.state, expected: s.expected === true })),
    postgres: tri(j.postgres),
    disks: arr(j.disks, 16).filter((d) => d && typeof d.mount === 'string' && nint(d.sizeBytes) > 0).map((d) => ({ mount: str(d.mount, 100), sizeBytes: nint(d.sizeBytes), availBytes: Math.max(0, nint(d.availBytes)) })),
    certs: arr(j.certs, 16).filter((c) => c && NAME_RE.test(c.name ?? '') && nint(c.notAfter) > 0).map((c) => ({ name: c.name, notAfter: nint(c.notAfter) })),
    timeSynced: tri(j.timeSynced),
    samba: parseSambaHealth(j.samba),
  }
}

export async function readLocalHealth(): Promise<NodeHealth | null> {
  try {
    const f = cfg().healthStatusFile
    const st = await fs.stat(f)
    if (!st.isFile() || st.size > 64 * 1024) return null
    return parseNodeHealth(JSON.parse(await fs.readFile(f, 'utf8')))
  } catch { return null }
}
