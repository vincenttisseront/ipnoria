// Découverte réseau : lancement, suivi, annulation, import des hôtes choisis. Un seul travail à la fois ; sous-réseaux déjà déclarés uniquement.
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { audit, fail, route } from '../utils/router'
import { one, query, setSetting, tx } from '../utils/db'
import { cfg } from '../utils/config'
import { isValidDnsName, normMac } from '../utils/net'
import { DiscoveryError, PORT_PRESETS, classify, discoverHosts, enumerateTargets, jobs, pingWorks, realDeps, runningJob, sweepJobs } from '../utils/discovery'
import type { Job, KnownAddr } from '../utils/discovery'
import { preImportSnapshot, record } from './importer'
import { leaseMap } from '../utils/leasemap'
import { ScheduleBody, viaDhcp, getFound, getLastRun, getMacChanges, dhcpScopeSubnetIds, getSchedule, runScheduled, scheduleRunning } from '../utils/discovery-schedule'

route('GET', '/discovery/capabilities', 'operator', async () => ({ icmp: await pingWorks(), maxTargets: 4096, presets: PORT_PRESETS }))

const startBody = z.object({
  subnet_ids: z.array(z.number().int().positive()).min(1).max(50),
  methods: z.object({ tcp: z.boolean(), icmp: z.boolean(), arp: z.boolean(), reverse: z.boolean(), leases: z.boolean() }),
  ports: z.union([z.enum(['basic', 'windows', 'web', 'infra']), z.array(z.number().int().min(1).max(65535)).min(1).max(20)]).default('basic'),
  timeoutMs: z.number().int().min(200).max(3000).default(800),
})

route('POST', '/discovery/start', 'operator', async (c) => {
  const b = await c.body(startBody)
  sweepJobs()
  if (runningJob()) fail(409, 'discovery_running')
  const subs = await query<any>('select id, text(cidr) as c from subnets where id = any($1)', [b.subnet_ids])
  if (subs.length !== new Set(b.subnet_ids).size) fail(404, 'not_found')
  let targets
  try { targets = enumerateTargets(subs.map((s) => s.c), cfg().allowPrivateFetch) } catch (e) { if (e instanceof DiscoveryError) fail(400, e.code); throw e }
  if (!targets.ips.length) fail(400, 'discovery_empty')
  const subnetByCidr = new Map<string, number>(subs.map((s) => [s.c as string, s.id as number]))
  const ports = Array.isArray(b.ports) ? b.ports : PORT_PRESETS[b.ports]!
  const job: Job = { id: randomUUID(), user: c.user!.username, state: 'running', startedAt: Date.now(), total: targets.ips.length, done: 0, alive: 0, warnings: targets.skipped, stop: false, probing: b.methods.tcp || b.methods.icmp || b.methods.arp }
  if (b.methods.icmp && !(await pingWorks())) { b.methods.icmp = false; job.warnings.push('icmp_unavailable') }
  jobs.set(job.id, job)
  await audit(c, 'discovery_start', 'discovery', job.id, { subnets: subs.map((s) => s.c), methods: b.methods, ports: b.methods.tcp ? ports : [] })
  // exécution en arrière-plan : la requête rend la main tout de suite, l'interface interroge l'avancement
  void (async () => {
    try {
      const found = await discoverHosts({ targets: targets.ips, ports, methods: b.methods, concurrency: 64, timeoutMs: b.timeoutMs }, realDeps(leaseMap),
        (d, a) => { job.done = d; job.alive = a }, () => job.stop)
      const known = await query<KnownAddr>('select id, subnet_id, host(ip) as ip, hostname, mac::text as mac, status from addresses where subnet_id = any($1)', [subs.map((s) => s.id)])
      const noMac = await dhcpScopeSubnetIds()
      job.result = classify(found, known, (ip) => subnetByCidr.get(targets.subnetOf.get(ip)!)!, (id) => !noMac.has(id))
      job.state = job.stop ? 'cancelled' : 'done'
    } catch (e: any) { job.state = 'error'; job.error = 'discovery_failed'; console.error('[discovery]', e?.message) }
  })()
  return { id: job.id, total: job.total, warnings: job.warnings }
})

// ---- Découverte planifiée (réglage unique pour le cluster ; seul le primaire exécute)
route('GET', '/discovery/schedule', 'operator', async () => ({ schedule: await getSchedule(), last: await getLastRun(), running: scheduleRunning() }))
route('PUT', '/discovery/schedule', 'admin', async (c) => {
  const b = await c.body(ScheduleBody)
  if (b.subnetIds.length) { const n = (await query<any>('select count(*)::int as n from subnets where id = any($1)', [[...new Set(b.subnetIds)]]))[0]!.n; if (n !== new Set(b.subnetIds).size) fail(404, 'not_found') }
  if (!b.methods.tcp && !b.methods.icmp && !b.methods.arp && !b.methods.reverse && !b.methods.leases) fail(400, 'discovery_no_method')
  await setSetting('discovery_schedule', b)
  await audit(c, 'discovery_schedule', 'discovery', undefined, { enabled: b.enabled, intervalHours: b.intervalHours, subnets: b.subnetIds.length })
  return { schedule: b }
})
route('POST', '/discovery/schedule/run', 'operator', async (c) => {
  if (scheduleRunning() || runningJob()) fail(409, 'discovery_running')
  const sch = await getSchedule()
  await audit(c, 'discovery_schedule_run', 'discovery')
  void runScheduled(sch)   // en arrière-plan : l'interface relit l'état
  return { started: true }
})

// ---- Hôtes trouvés par la découverte planifiée et absents de l'IPAM : liste, puis import au choix de l'utilisateur
route('GET', '/discovery/found', 'operator', async () => {
  const f = await getFound(); f.hosts = f.hosts.filter((h) => !viaDhcp(h.via))   // listes mémorisées avant la 0.12.22 : les postes DHCP en sont retirés
  // une adresse importée entre-temps (ou saisie à la main) n'a plus à figurer dans la liste
  const known = f.hosts.length ? new Set((await query<any>('select host(ip) as ip from addresses where host(ip) = any($1)', [f.hosts.map((h) => h.ip)])).map((r) => r.ip)) : new Set<string>()
  const subs = new Map((await query<any>('select id, text(cidr) as cidr, name from subnets where id = any($1)', [[...new Set(f.hosts.map((h) => h.subnetId))]])).map((r) => [r.id, r]))
  const hosts = f.hosts.filter((h) => !known.has(h.ip)).map((h) => ({ ...h, subnet: subs.get(h.subnetId)?.cidr ?? null, subnetName: subs.get(h.subnetId)?.name ?? null }))
  return { at: f.at || null, hosts }
})
route('POST', '/discovery/found/import', 'operator', async (c) => {
  const b = await c.body(z.object({ ips: z.array(z.string().max(45)).min(1).max(500) }))
  const f = await getFound(); f.hosts = f.hosts.filter((h) => !viaDhcp(h.via))
  const pick = new Set(b.ips), todo = f.hosts.filter((h) => pick.has(h.ip))
  if (!todo.length) fail(404, 'not_found')
  const snapshotId = await preImportSnapshot(c, `avant import de la découverte planifiée (${todo.length} adresse(s))`)
  const out = { created: 0, updated: 0, skipped: 0, snapshotId }
  await tx(async (cl) => {
    for (const h of todo) {
      const host = h.name && isValidDnsName(h.name, false) ? h.name : null
      const r = await cl.query("insert into addresses (subnet_id, ip, status, hostname, mac, description, source, last_seen) values ($1,$2,'used',$3,$4,$5,'discovery',now()) on conflict (subnet_id, ip) do nothing",
        [h.subnetId, h.ip, host, h.mac, `découvert le ${new Date().toISOString().slice(0, 10)}`])
      if (r.rowCount) out.created++; else out.skipped++
    }
  })
  // la liste et le compteur de l'alerte reflètent aussitôt ce qui reste à traiter
  const rest = f.hosts.filter((h) => !pick.has(h.ip))
  const present = rest.length ? new Set((await query<any>('select host(ip) as ip from addresses where host(ip) = any($1)', [rest.map((h) => h.ip)])).map((r) => r.ip)) : new Set<string>()
  const left = rest.filter((h) => !present.has(h.ip))   // saisies à la main entre-temps : plus à traiter
  await setSetting('discovery_found', { at: f.at, hosts: left })
  const last = await getLastRun(); if (last) await setSetting('discovery_schedule_last', { ...last, unknown: left.length })
  await record(c, 'discovery', undefined, out, snapshotId)
  await audit(c, 'discovery_import', 'discovery', undefined, out)
  return out
})

// ---- Adresses qui répondent avec une MAC différente de l'IPAM (découverte planifiée) : voir, adopter la nouvelle MAC ou garder celle de l'IPAM
route('GET', '/discovery/mac-changed', 'operator', async () => {
  const noMac = await dhcpScopeSubnetIds()
  const f = await getMacChanges(); f.hosts = f.hosts.filter((h) => !noMac.has(h.subnetId))   // une étendue DHCP créée depuis le dernier passage efface ses lignes
  const ips = f.hosts.map((h) => h.ip)
  // l'IPAM a pu changer depuis le dernier passage : on ne montre que ce qui diffère encore
  const cur = ips.length ? new Map((await query<any>('select host(ip) as ip, mac::text as mac, hostname from addresses where host(ip) = any($1)', [ips])).map((r) => [r.ip, r])) : new Map<string, any>()
  const subs = new Map((await query<any>('select id, text(cidr) as cidr, name from subnets where id = any($1)', [[...new Set(f.hosts.map((h) => h.subnetId))]])).map((r) => [r.id, r]))
  const hosts = f.hosts.filter((h) => { const c = cur.get(h.ip); return c?.mac && normMac(c.mac) !== h.seenMac })
    .map((h) => ({ ...h, ipamMac: normMac(cur.get(h.ip).mac), hostname: cur.get(h.ip).hostname ?? h.hostname, subnet: subs.get(h.subnetId)?.cidr ?? null }))
  return { at: f.at || null, hosts }
})
route('POST', '/discovery/mac-changed/resolve', 'operator', async (c) => {
  const b = await c.body(z.object({ action: z.enum(['adopt', 'keep']), ips: z.array(z.string().max(45)).min(1).max(200) }).strict())
  const noMac = await dhcpScopeSubnetIds()
  const f = await getMacChanges(), pick = new Set(b.ips), todo = f.hosts.filter((h) => pick.has(h.ip) && !noMac.has(h.subnetId))
  if (!todo.length) fail(404, 'not_found')
  const out = { action: b.action, count: todo.length, snapshotId: null as number | null }
  if (b.action === 'adopt') {
    out.snapshotId = await preImportSnapshot(c, `avant adoption de la MAC vue par la découverte (${todo.length} adresse(s))`)
    await tx(async (cl) => { for (const h of todo) await cl.query('update addresses set mac = $3::macaddr where subnet_id = $1 and host(ip) = $2', [h.subnetId, h.ip, h.seenMac]) })
  }
  // la liste et le compteur de l'alerte reflètent aussitôt ce qui reste à traiter
  const left = f.hosts.filter((h) => !pick.has(h.ip))
  await setSetting('discovery_macchanged', { at: f.at, hosts: left })
  const last = await getLastRun(); if (last) await setSetting('discovery_schedule_last', { ...last, macChanged: left.length })
  await audit(c, b.action === 'adopt' ? 'discovery_mac_adopt' : 'discovery_mac_keep', 'discovery', undefined, { ips: todo.map((h) => h.ip).slice(0, 20), ...out })
  return out
})

const getJob = (id: string): Job => { const j = jobs.get(id); if (!j) fail(404, 'not_found'); return j }
route('GET', '/discovery/:id', 'operator', async (c) => {
  const j = getJob(c.params.id!)
  return { id: j.id, state: j.state, total: j.total, done: j.done, alive: j.alive, warnings: j.warnings, error: j.error, result: j.state === 'running' ? undefined : j.result }
})
route('POST', '/discovery/:id/cancel', 'operator', async (c) => { const j = getJob(c.params.id!); j.stop = true; return { ok: true } })

route('POST', '/discovery/:id/commit', 'operator', async (c) => {
  const j = getJob(c.params.id!)
  if (j.state !== 'done' && j.state !== 'cancelled') fail(409, 'discovery_running')
  const b = await c.body(z.object({ ips: z.array(z.string().max(45)).max(4096), updateKnown: z.boolean().default(false) }))
  const pick = new Set(b.ips), hosts = (j.result?.hosts ?? [])
  const snapshotId = await preImportSnapshot(c, `avant import de la découverte (${pick.size} adresse(s))`)
  const out = { created: 0, updated: 0, skipped: 0, snapshotId }
  await tx(async (cl) => {
    for (const h of hosts) {
      if (h.status === 'new' && pick.has(h.ip)) {
        const name = h.ptr ?? h.leaseName, host = name && isValidDnsName(name.toLowerCase(), false) ? name.toLowerCase() : null
        const r = await cl.query("insert into addresses (subnet_id, ip, status, hostname, mac, description, source, last_seen) values ($1,$2,'used',$3,$4,$5,'discovery',now()) on conflict (subnet_id, ip) do nothing",
          [h.subnetId, h.ip, host, h.mac && normMac(h.mac), `découvert le ${new Date().toISOString().slice(0, 10)}`])
        if (r.rowCount) out.created++; else out.skipped++
      } else if (h.known && b.updateKnown) {
        // adresses connues : on note qu'elles répondent, et on complète sans jamais remplacer ce qui est déjà saisi
        const r = await cl.query('update addresses set reachable = true, checked_at = now(), last_seen = now(), mac = coalesce(mac, $2::macaddr), hostname = coalesce(hostname, $3), updated_at = now() where id = $1',
          [h.known.id, h.mac && normMac(h.mac), (h.ptr ?? h.leaseName) && isValidDnsName((h.ptr ?? h.leaseName)!.toLowerCase(), false) ? (h.ptr ?? h.leaseName)!.toLowerCase() : null])
        out.updated += r.rowCount ?? 0
      }
    }
  })
  // hôtes connus qui n'ont répondu à aucune sonde active : marqués injoignables (jamais pour des méthodes seulement passives)
  if (b.updateKnown && j.probing && j.state === 'done') {
    const gone = (j.result?.stale ?? []).map((x) => x.ip)
    if (gone.length) await query('update addresses set reachable = false, checked_at = now() where host(ip) = any($1)', [gone])
  }
  await record(c, 'discovery', undefined, out, snapshotId)
  await audit(c, 'discovery_import', 'discovery', j.id, out)
  return out
})

export const registered = true
