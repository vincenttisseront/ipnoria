// Unitaires : redémarrage d'un service de ce nœud depuis le tableau de bord (liste fermée, jamais un service actif, résultat par code).
import { mkdtempSync, readFileSync, writeFileSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import fr from '../app/i18n/fr'
import en from '../app/i18n/en'
import { RESTARTABLE, canRestart, depositServiceRequest, isRestartable, readServiceResult, serviceRequestPending } from '../server/utils/services'

const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), 'utf8')

describe('services redémarrables', () => {
  it('liste fermée : l\'heure et l\'adresse de service, jamais un service critique', () => {
    expect([...RESTARTABLE]).toEqual(['time', 'keepalived'])
    for (const n of ['console', 'dns', 'dhcp', 'postgresql', 'patroni', 'etcd', 'firewall', 'samba', '', 'time; reboot', '../x']) expect(isRestartable(n)).toBe(false)
  })
  it('la même liste est revalidée par root (ddibuntu-service)', () => {
    const sh = read('../../src/rootfs/usr/local/sbin/ddibuntu-service')
    expect(sh).toContain(`in ("time", "keepalived")`)
    expect(sh).toContain('keepalived) echo keepalived.service')
    expect(sh).not.toMatch(/ddibuntu-console|named|postgresql/)
  })
  it('proposé seulement pour un service attendu, arrêté ou en échec', () => {
    expect(canRestart({ name: 'time', state: 'inactive', expected: true })).toBe(true)
    expect(canRestart({ name: 'keepalived', state: 'failed', expected: true })).toBe(true)
    for (const state of ['active', 'activating', 'reloading', 'deactivating', 'absent']) expect(canRestart({ name: 'time', state, expected: true })).toBe(false)
    expect(canRestart({ name: 'time', state: 'inactive', expected: false })).toBe(false)   // non attendu sur ce nœud
    expect(canRestart({ name: 'dns', state: 'failed', expected: true })).toBe(false)       // hors liste
  })
})

describe('demande et résultat', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ddi-svc-'))
  afterEach(() => { delete process.env.DDI_GENERATED_DIR; delete process.env.DDI_SERVICE_RESULT })
  it('dépose {action, name} et signale la demande en attente', async () => {
    process.env.DDI_GENERATED_DIR = dir
    expect(await serviceRequestPending()).toBe(false)
    const r = await depositServiceRequest('time')
    expect(r.requestedAt).toBeGreaterThan(1_700_000_000)
    expect(JSON.parse(readFileSync(join(dir, '.service-request'), 'utf8'))).toEqual({ action: 'restart', name: 'time' })
    expect(await serviceRequestPending()).toBe(true)
  })
  it('lit le résultat publié par root, et rejette tout ce qui n\'est pas un code connu', async () => {
    process.env.DDI_SERVICE_RESULT = join(dir, 'service-result.json')
    expect(await readServiceResult()).toBeNull()
    writeFileSync(process.env.DDI_SERVICE_RESULT, JSON.stringify({ at: 1_800_000_000, action: 'restart', name: 'time', ok: true, code: 'restarted' }))
    expect(await readServiceResult()).toEqual({ at: 1_800_000_000, name: 'time', ok: true, code: 'restarted' })
    writeFileSync(process.env.DDI_SERVICE_RESULT, JSON.stringify({ at: 1, name: 'time', ok: true, code: 'texte libre inattendu' }))
    expect(await readServiceResult()).toBeNull()
    writeFileSync(process.env.DDI_SERVICE_RESULT, 'pas du json')
    expect(await readServiceResult()).toBeNull()
  })
  it('un lien symbolique déposé à la place de la demande compte aussi comme demande en attente (root l\'ignore et le retire)', async () => {
    process.env.DDI_GENERATED_DIR = mkdtempSync(join(tmpdir(), 'ddi-svc-'))
    symlinkSync('/etc/hostname', join(process.env.DDI_GENERATED_DIR, '.service-request'))
    expect(await serviceRequestPending()).toBe(true)
  })
})

describe('route et interface', () => {
  const handler = read('../server/handlers/services.ts')
  it('réservée aux administrateurs, journalisée, et admise sur un secondaire (aucune écriture en base)', () => {
    expect(handler).toContain(`route('POST', '/system/services/restart', 'admin'`)
    expect(handler).toContain(`audit(c, 'service.restart'`)
    expect(read('../server/utils/router.ts')).toContain(`'/system/services/restart'`)
    expect(read('../server/api/[...slug].ts')).toContain(`handlers/services`)
  })
  it('l\'unité vient de root, jamais de la requête : le corps ne contient que le nom', () => {
    expect(handler).toContain('z.object({ name: z.string()')
    expect(handler).toContain('.strict()')
  })
  it('traductions françaises et anglaises présentes pour chaque message', () => {
    const keys = ['dash.svc.restart', 'dash.svc.restart_label', 'dash.svc.restart_title', 'dash.svc.restart_msg', 'dash.svc.restart_note.keepalived', 'dash.svc.restarting',
      ...['restarted', 'already_active', 'failed', 'absent', 'invalid', 'timeout'].map((c) => `dash.svc.result.${c}`),
      'dash.cluster.svc_down_names', 'alerts.handle_on_node', 'dash.cluster.open_node', 'dash.cluster.open_node_hint', 'err.service_not_restartable', 'err.service_running', 'err.service_absent']
    for (const k of keys) { expect(fr[k], `fr ${k}`).toBeTruthy(); expect(en[k], `en ${k}`).toBeTruthy() }
    for (const k of keys) expect([...fr[k]!.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort(), `variables ${k}`).toEqual([...en[k]!.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort())
  })
  it('l\'alerte d\'un service en défaut mène au bon nœud : tableau de bord ici, console du nœud concerné sinon', () => {
    const panel = read('../app/components/AlertsPanel.vue')
    expect(panel).toContain('remoteNodeIp(a)')
    expect(panel).toContain(`/^node\\.(service_down|time_unsynced)$/`)
    expect(panel).toContain('openConsole(')
  })
  it('le tableau de bord confirme dans une fenêtre maison et affiche une attente', () => {
    const page = read('../app/pages/index.vue')
    expect(page).toContain('await ask(')
    expect(page).toContain('animate-spin')
    expect(page).not.toMatch(/\b(confirm|alert|prompt)\s*\(/)
  })
})
