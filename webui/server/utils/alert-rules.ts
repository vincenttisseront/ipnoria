// Règles d'alerte : fonction PURE (aucun accès disque, base ou réseau) qui transforme une photographie de l'appliance en constats.
// Le moteur (alert-engine.ts) s'occupe du cycle de vie (ouverture, rappel, résolution), des silences et des notifications.
import type { ClusterState } from './cluster'
import type { NodeHealth } from './health'
import type { BackupResult, BackupStatus } from './backup'
import type { PkiStatus } from './pki'
import type { PkiUpdate } from './pki-update'
import { pkiProtection } from './pki-protection'

export type Severity = 'critical' | 'warning' | 'info'
export const SEVERITY_RANK: Record<Severity, number> = { info: 0, warning: 1, critical: 2 }

export interface Thresholds {
  diskWarn: number; diskCrit: number            // % utilisé
  certWarnDays: number; certCritDays: number    // jours avant l'échéance
  lagMiB: number                                 // retard de réplication (Mio)
  backupMaxAgeHours: number                      // 0 = 2 × l'intervalle des sauvegardes
  subnetWarn: number; subnetCrit: number         // % d'un sous-réseau utilisé
}
export const DEFAULT_THRESHOLDS: Thresholds = { diskWarn: 85, diskCrit: 95, certWarnDays: 30, certCritDays: 7, lagMiB: 64, backupMaxAgeHours: 0, subnetWarn: 90, subnetCrit: 98 }

export interface SubnetUsage { cidr: string; name: string; percent: number; used: number; capacity: number }
export interface Snapshot {
  now: number                                    // secondes epoch
  cluster: ClusterState | null
  localHealth: NodeHealth | null
  backup: BackupStatus | null
  backupResult: BackupResult | null
  pki?: PkiStatus | null                         // état de la PKI de CE nœud (absent = non évalué)
  pkiUpdate?: PkiUpdate | null                   // recherche de versions et mise à jour de l'image d'EJBCA (0.14.7)
  subnets: SubnetUsage[]
  hygiene?: Hygiene                              // absent = non évalué (ex. nœud secondaire)
}
export interface Hygiene { ghosts: number; ghostDays: number; scanAt: number | null; unknown: number; macChanged: number }
// Mémoire entre deux évaluations : leader connu, et suivi des pannes de nœuds (depuis quand, retour constaté) pour gérer le retour à la normale.
export interface Memory { leader: string | null; leaderChangedAt: number | null; down?: Record<string, number>; recovered?: Record<string, { at: number; downFor: number }> }
export interface Finding { key: string; rule: string; severity: Severity; node: string; subject: string; params: Record<string, string | number> }

// Catalogue : identifiant → gravité par défaut (la gravité réelle d'un constat peut en différer : service secondaire, seuil critique…).
export const RULES: Record<string, Severity> = {
  'cluster.state_stale': 'critical', 'cluster.quorum_lost': 'critical', 'cluster.quorum_margin': 'warning', 'cluster.member_down': 'critical', 'cluster.no_leader': 'critical',
  'cluster.etcd_unhealthy': 'critical', 'cluster.replica_lag': 'warning', 'cluster.replica_unhealthy': 'warning', 'cluster.leader_changed': 'info', 'cluster.vip_not_held': 'warning',
  'cluster.node_recovered': 'info', 'cluster.resync_in_progress': 'info', 'cluster.failback_ready': 'info',
  'node.health_stale': 'critical', 'node.service_down': 'critical', 'node.postgres_down': 'critical', 'node.disk_low': 'warning', 'node.cert_expiry': 'warning',
  'node.time_unsynced': 'warning', 'node.memory_low': 'warning',
  'backup.state_stale': 'warning', 'backup.none': 'warning', 'backup.too_old': 'warning', 'backup.archiver_failing': 'critical', 'backup.run_failed': 'warning', 'backup.verify_failed': 'critical',
  'pki.no_recovery_key': 'warning', 'pki.backup_disabled': 'warning', 'pki.bundle_missing': 'warning',
  'pki.update_available': 'info', 'pki.update_pending': 'warning', 'pki.update_failed': 'warning',
  'ipam.subnet_full': 'warning', 'ipam.ghosts': 'info', 'ipam.unknown_hosts': 'warning', 'ipam.mac_changed': 'warning',
  'samba.replication_failing': 'warning', 'samba.time_unsigned': 'warning', 'samba.sysvol_conflict': 'warning', 'samba.sysvol_failing': 'warning', 'samba.roles_stuck': 'warning',
  'samba.status_stale': 'warning', 'samba.cve': 'critical',
}
export const RULE_IDS = Object.keys(RULES)

// Services dont l'arrêt est critique (ce sont eux qui servent les clients ou portent les données) ; les autres ne déclenchent qu'un avertissement.
const CRITICAL_SERVICES = new Set(['console', 'dns', 'dhcp', 'postgresql', 'patroni', 'etcd'])
const TRANSIENT = new Set(['activating', 'reloading', 'deactivating'])
const LEADER_CHANGED_WINDOW_S = 3600
const RECOVERED_WINDOW_S = 3600            // « nœud revenu » reste affiché une heure
const SYNC_LAG_BYTES = 1024 * 1024         // en dessous : réplique considérée comme rattrapée
const SAMBA_STATUS_MAX_AGE_S = 900        // état du contrôleur republié toutes les 2 min par l'entretien : au-delà de 15 min, l'entretien ne tourne plus

const f = (rule: string, severity: Severity, node = '', subject = '', params: Record<string, string | number> = {}): Finding => ({ key: `${rule}|${node}|${subject}`, rule, severity, node, subject, params })

// Santé de tous les nœuds connus : relayée par etcd (cluster) + fichier local ; pour un même nœud, le plus récent l'emporte.
export function mergedHealth(s: Snapshot): Record<string, NodeHealth> {
  const nodes: Record<string, NodeHealth> = { ...(s.cluster?.health ?? {}) }
  if (s.localHealth) { const cur = nodes[s.localHealth.node]; if (!cur || s.localHealth.at >= cur.at) nodes[s.localHealth.node] = s.localHealth }
  return nodes
}

export function evaluate(s: Snapshot, th: Thresholds, memory: Memory): { findings: Finding[]; memory: Memory } {
  const out: Finding[] = []
  const mem: Memory = { ...memory }
  const cl = s.cluster

  // ------------------------------------------------------------ cluster
  if (cl) {
    if (cl.stale) out.push(f('cluster.state_stale', 'critical', cl.node, '', { ageSeconds: cl.ageSeconds }))
    else {
      const q = cl.etcd.quorum
      if (q) {
        if (!q.hasQuorum) out.push(f('cluster.quorum_lost', 'critical', '', '', { healthy: q.healthy, needed: q.needed, voters: q.voters }))
        else if (q.tolerance === 0 && q.voters > 1) out.push(f('cluster.quorum_margin', 'warning', '', '', { healthy: q.healthy, needed: q.needed, voters: q.voters }))
        for (const m of q.members) {
          if (!m.reachable || !m.healthy) out.push(f('cluster.member_down', m.role === 'witness' ? 'warning' : 'critical', m.name, '', { role: m.role, reachable: m.reachable ? 1 : 0 }))
        }
      } else if (!cl.etcd.healthy) out.push(f('cluster.etcd_unhealthy', 'critical', cl.node))
      const dataNodes = cl.nodes.filter((n) => n.role === 'data')
      if (dataNodes.length > 0 && !cl.leader) out.push(f('cluster.no_leader', 'critical', '', '', { dataNodes: dataNodes.length }))
      for (const n of dataNodes) {
        if (n.patroniRole === undefined || n.name === cl.leader) continue
        if (typeof n.lagBytes === 'number' && n.lagBytes > th.lagMiB * 1024 * 1024) out.push(f('cluster.replica_lag', 'warning', n.name, '', { lagMiB: Math.round(n.lagBytes / 1048576) }))
        if (n.state && !['running', 'streaming'].includes(n.state)) out.push(f('cluster.replica_unhealthy', 'warning', n.name, '', { state: n.state }))
      }
      if (cl.vip && cl.localRole === 'leader' && !cl.vip.held) out.push(f('cluster.vip_not_held', 'warning', cl.node, '', { address: cl.vip.address }))
      // changement de leader : événement (mémorisé), actif une heure puis résolu seul
      if (cl.leader) {
        if (mem.leader && mem.leader !== cl.leader) { mem.leaderChangedAt = s.now; out.push(f('cluster.leader_changed', 'info', cl.leader, '', { from: mem.leader, to: cl.leader })) }
        else if (mem.leaderChangedAt && s.now - mem.leaderChangedAt < LEADER_CHANGED_WINDOW_S && mem.leader === cl.leader) out.push(f('cluster.leader_changed', 'info', cl.leader, '', { from: '', to: cl.leader }))
        mem.leader = cl.leader
      }
    }
  }
  if (mem.leaderChangedAt && s.now - mem.leaderChangedAt >= LEADER_CHANGED_WINDOW_S) mem.leaderChangedAt = null

  // ------------------------------------------------------------ santé des nœuds : relayée par etcd (cluster) + fichier local ; le plus récent l'emporte
  const nodes = mergedHealth(s)
  const age = (h: NodeHealth) => Math.max(0, Math.round(s.now - h.at))
  for (const [name, h] of Object.entries(nodes)) {
    const a = age(h)
    if (a > 180) { out.push(f('node.health_stale', h.role === 'witness' ? 'warning' : 'critical', name, '', { ageSeconds: a })); continue }   // données périmées : pas de constat dessus
    for (const sv of h.services) {
      if (!sv.expected || sv.state === 'active' || TRANSIENT.has(sv.state)) continue
      out.push(f('node.service_down', CRITICAL_SERVICES.has(sv.name) ? 'critical' : 'warning', name, sv.name, { state: sv.state }))
    }
    if (h.postgres === false) out.push(f('node.postgres_down', 'critical', name))
    for (const d of h.disks) {
      const used = Math.round(((d.sizeBytes - d.availBytes) / d.sizeBytes) * 1000) / 10
      if (used >= th.diskWarn) out.push(f('node.disk_low', used >= th.diskCrit ? 'critical' : 'warning', name, d.mount, { percent: used, freeMiB: Math.round(d.availBytes / 1048576) }))
    }
    for (const c of h.certs) {
      const days = Math.floor((c.notAfter - s.now) / 86400)
      if (days <= th.certWarnDays) out.push(f('node.cert_expiry', days <= th.certCritDays ? 'critical' : 'warning', name, c.name, { days }))
    }
    if (h.timeSynced === false) out.push(f('node.time_unsynced', 'warning', name))
    if (h.memory.totalKb > 0 && h.memory.availKb / h.memory.totalKb < 0.05) out.push(f('node.memory_low', 'warning', name, '', { percent: Math.round((1 - h.memory.availKb / h.memory.totalKb) * 1000) / 10 }))
  }

  // ------------------------------------------------------------ retour à la normale : nœud revenu, resynchronisation, bascule de retour possible
  // Seulement sur un état de cluster frais : un état périmé ne prouve ni la panne ni le retour.
  if (cl && !cl.stale) {
    const downNow = new Set<string>()
    for (const x of out) if (x.rule === 'cluster.member_down' || x.rule === 'node.health_stale') downNow.add(x.node)
    const down = { ...(mem.down ?? {}) }, rec = { ...(mem.recovered ?? {}) }
    for (const n of downNow) { if (!(n in down)) down[n] = s.now; delete rec[n] }
    for (const n of Object.keys(down)) if (!downNow.has(n)) { rec[n] = { at: s.now, downFor: Math.max(0, s.now - down[n]!) }; delete down[n] }
    for (const [n, r] of Object.entries(rec)) if (s.now - r.at >= RECOVERED_WINDOW_S) delete rec[n]
    if (Object.keys(down).length) mem.down = down; else delete mem.down
    if (Object.keys(rec).length) mem.recovered = rec; else delete mem.recovered
    const byName = new Map(cl.nodes.map((n) => [n.name, n]))
    const syncing = (n?: { patroniRole?: string; state?: string; lagBytes?: number | null }) => !!n && n.patroniRole !== undefined && n.patroniRole !== 'leader' && (!['running', 'streaming'].includes(n.state ?? '') || (typeof n.lagBytes === 'number' && n.lagBytes > SYNC_LAG_BYTES))
    for (const [n, r] of Object.entries(rec)) {
      const node = byName.get(n)
      if (syncing(node)) out.push(f('cluster.resync_in_progress', 'info', n, '', { state: node!.state ?? '', lagMiB: Math.round((node!.lagBytes ?? 0) / 1048576) }))
      else out.push(f('cluster.node_recovered', 'info', n, '', { downSeconds: r.downFor, min: Math.max(1, Math.round(r.downFor / 60)), synced: node && node.patroniRole !== undefined ? 1 : 0 }))
    }
    // le nœud préféré est revenu, sain et rattrapé alors que le primaire est ailleurs : on le dit (jamais de bascule automatique)
    const pref = cl.preferred?.node, q = cl.etcd.quorum
    if (pref && cl.leader && pref !== cl.leader && !downNow.has(pref) && !rec[pref] && (!q || q.hasQuorum)) {
      const pn = byName.get(pref)
      if (pn && pn.patroniRole !== undefined && !syncing(pn) && ['running', 'streaming'].includes(pn.state ?? '')) out.push(f('cluster.failback_ready', 'info', pref, '', { leader: cl.leader }))
    }
  }

  // ------------------------------------------------------------ sauvegardes (nœuds porteurs d'une base ; l'état d'un arbitre ne compte pas)
  const b = s.backup
  if (b && b.enabled && b.role !== 'witness') {
    const node = b.node
    if (b.stale) out.push(f('backup.state_stale', 'warning', node, '', { ageSeconds: b.ageSeconds }))
    else {
      const max = (th.backupMaxAgeHours > 0 ? th.backupMaxAgeHours : Math.max(1, b.intervalHours) * 2) * 3600
      const last = b.backups.reduce((m, x) => Math.max(m, x.finishedAt), 0)
      if (b.backups.length === 0) out.push(f('backup.none', 'warning', node))
      else if (s.now - last > max) out.push(f('backup.too_old', s.now - last > 2 * max ? 'critical' : 'warning', node, '', { hours: Math.floor((s.now - last) / 3600), maxHours: Math.round(max / 3600) }))
      const lv = b.lastVerify
      if (lv && !lv.ok && s.now - lv.at < 14 * 86400) out.push(f('backup.verify_failed', 'critical', node, '', { bad: lv.badBackups, badWal: lv.badWal }))
      const a = b.archiver
      if (a && a.failedCount > 0 && a.lastFailedAt !== null && (a.lastArchivedAt === null || a.lastFailedAt > a.lastArchivedAt) && s.now - a.lastFailedAt < 86400) {
        out.push(f('backup.archiver_failing', 'critical', node, '', { failed: a.failedCount, wal: a.lastFailedWal ?? '' }))
      }
    }
  }
  const r = s.backupResult
  if (r && r.action === 'run' && !r.ok && s.now - r.at < 86400) out.push(f('backup.run_failed', 'warning', b?.node ?? '', '', { message: r.message.slice(0, 120) }))

  // ------------------------------------------------------------ PKI : les secrets qui rendent lisibles les clés des autorités sont-ils sauvegardés ? (0.14.5)
  // Seulement quand la PKI porte au moins une autorité : avant, il n'y a rien à perdre. « pending » (clé enregistrée après la dernière sauvegarde) n'alerte pas : la prochaine suffit.
  const pk = s.pki
  if (pk && (pk.casCount ?? 0) > 0) {
    const node = b?.node ?? ''
    const pr = pkiProtection(pk, b)
    if (pr.state === 'no_key') out.push(f('pki.no_recovery_key', 'warning', node, '', { cas: pk.casCount ?? 0 }))
    else if (pr.state === 'backup_off') out.push(f('pki.backup_disabled', 'warning', node, '', { cas: pk.casCount ?? 0 }))
    else if (pr.state === 'no_bundle') out.push(f('pki.bundle_missing', 'warning', node, '', { reason: pr.reason }))
  }

  // ------------------------------------------------------------ PKI : mises à jour de l'image d'EJBCA (0.14.7)
  // Une version permise est disponible (sauf pendant une mise à jour ou tant qu'une autre attend sa validation) ; une mise à jour reste sans validation plus d'un jour (le retour
  // arrière occupe de la place et la sauvegarde n'est gardée que quelques jours) ; une mise à jour a échoué ou a été annulée d'office (retour arrière manuel : pas d'alerte).
  const pu = s.pkiUpdate
  if (pu && pk?.installed) {
    const node = b?.node ?? '', job = pu.job, at = job ? job.finishedAt || job.updatedAt : 0
    const open = job?.state === 'running' || job?.state === 'pending'
    if (job?.state === 'pending' && s.now - at > 86400) out.push(f('pki.update_pending', 'warning', node, job.to, { to: job.to, hours: Math.floor((s.now - at) / 3600) }))
    else if (!open && pu.latest) out.push(f('pki.update_available', 'info', node, pu.latest, { version: pu.latest, current: pu.current }))
    if (job && (job.state === 'failed' || (job.state === 'rolled_back' && job.reason !== 'manual')) && s.now - at < 7 * 86400) {
      out.push(f('pki.update_failed', 'warning', node, job.to, { to: job.to, from: job.from, state: job.state }))
    }
  }

  // ------------------------------------------------------------ IPAM : sous-réseaux presque pleins (les très petits sont ignorés : un /30 plein est normal)
  for (const u of s.subnets) {
    if (u.capacity < 16 || u.percent < th.subnetWarn) continue
    out.push(f('ipam.subnet_full', u.percent >= th.subnetCrit ? 'critical' : 'warning', '', u.cidr, { percent: u.percent, used: u.used, capacity: u.capacity, name: u.name }))
  }

  // ------------------------------------------------------------ IPAM : hygiène (adresses fantômes, hôtes inconnus, MAC changée) ; les deux derniers viennent de la découverte planifiée
  const hy = s.hygiene
  if (hy) {
    if (hy.ghosts > 0) out.push(f('ipam.ghosts', 'info', '', '', { count: hy.ghosts, days: hy.ghostDays }))
    if (hy.scanAt && s.now - hy.scanAt < 7 * 86400) {
      if (hy.unknown > 0) out.push(f('ipam.unknown_hosts', 'warning', '', '', { count: hy.unknown }))
      if (hy.macChanged > 0) out.push(f('ipam.mac_changed', 'warning', '', '', { count: hy.macChanged }))
    }
  }

  // ------------------------------------------------------------ contrôleurs de domaine hébergés (module Samba AD) : un constat par contrôleur, d'après la santé
  // publiée par chaque nœud (relayée par etcd). L'arrêt du service lui-même est couvert par node.service_down (« samba »).
  for (const h of Object.values(mergedHealth(s))) {
    const sb = h.samba
    if (!sb || h.stale) continue
    const node = h.node, dc = sb.dc
    if (sb.cveFixed === false) out.push(f('samba.cve', 'critical', node, dc, { version: sb.version, min: sb.cveMin }))
    if (!sb.active) continue
    if (sb.statusAt > 0 && s.now - sb.statusAt > SAMBA_STATUS_MAX_AGE_S) out.push(f('samba.status_stale', 'warning', node, dc, { minutes: Math.floor((s.now - sb.statusAt) / 60) }))
    if (sb.peers > 1 && sb.replication && sb.replication.failing > 0) out.push(f('samba.replication_failing', 'warning', node, dc, { failing: sb.replication.failing, partitions: sb.replication.partitions }))
    const n = sb.ntp
    if (n && !(n.chrony && n.configured && n.signd && n.listening)) out.push(f('samba.time_unsigned', 'warning', node, dc, { reason: !n.chrony ? 'chrony' : !n.configured ? 'config' : !n.signd ? 'signd' : 'listen' }))
    const v = sb.sysvol
    if (v?.state === 'conflict') out.push(f('samba.sysvol_conflict', 'warning', node, dc, { count: v.count, names: (v.names ?? []).join(', ') }))
    else if (v?.state === 'error' && s.now - v.at < 3600) out.push(f('samba.sysvol_failing', 'warning', node, dc, { message: v.message.slice(0, 120) }))
    // B3c : le suivi des rôles est en marche mais ne peut pas finir (SYSVOL non à jour chez le détenteur, détenteur muet, transfert refusé)
    const ro = sb.roles
    if (ro && ['blocked', 'holder_down', 'error'].includes(ro.state) && s.now - ro.at < 3600) out.push(f('samba.roles_stuck', 'warning', node, dc, { state: ro.state, waiting: ro.waiting, message: (ro.message || ro.state).slice(0, 120) }))
  }

  // un seul constat par clé (la première occurrence gagne)
  const seen = new Set<string>()
  return { findings: out.filter((x) => (seen.has(x.key) ? false : (seen.add(x.key), true))), memory: mem }
}
