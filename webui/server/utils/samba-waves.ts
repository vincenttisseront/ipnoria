// B5.1 — vagues d'activation des comptes repris. Une vague = des utilisateurs créés par la reprise (identifiants de la source).
// Activer une vague : la console génère un mot de passe temporaire par utilisateur, le dépose pour root (0600, effacé par root), root le pose
// (« à changer à la prochaine ouverture de session ») et réactive le compte ; la console envoie ENSUITE le courriel, puis oublie le mot de
// passe. Les mots de passe ne vivent qu'en mémoire, le temps de l'opération : ni base, ni fichier de la console, ni audit, ni journal.
// Prérequis : chaque utilisateur a une adresse valide ; le serveur SMTP (celui des alertes) chiffre la connexion ET vérifie le certificat.
// État des vagues gardé sur CE nœud (celui du contrôleur, comme le plan de reprise), sans secret.
import { randomInt, randomUUID } from 'node:crypto'
import { promises as fs } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { cfg } from './config'
import { ADDRESS_RE, sendMail } from './smtp'
import { loadConfig, plain, type AlertConfig } from './alert-config'
import { depositSambaRequest } from './samba'

export interface Account { id: string; sid?: string; sam: string; upn: string; mail: string; name: string; enabled: boolean; mustChange: boolean; lastLogon: number }
export interface AccountsState { at: number; mode: string; ok: boolean; message?: string; realm?: string; netbios?: string; accounts: Account[]; results?: { id: string; sam?: string; ok: boolean; error?: string; detail?: string }[] }
export interface MailState { at: number; ok: boolean; detail?: string }
/** B5.2 : état d'un poste de la vague (aucun secret : le mot de passe de jonction n'existe que le temps de la réponse au poste). */
export interface ComputerState { contacts: number; lastContact: number; stagedAt?: number; profiles?: number; error?: string }
export interface Wave {
  id: string; name: string; createdAt: number; users: string[]; activatedAt?: number; deactivatedAt?: number; mail: Record<string, MailState>
  computers?: string[]; computersOpenedAt?: number; computersClosedAt?: number; comp?: Record<string, ComputerState>
}
export interface WaveStore { waves: Wave[] }

const ID = /^[0-9a-f]{32}$/
const str = (v: unknown, n: number) => (typeof v === 'string' ? v.slice(0, n) : '')
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)

export function parseAccounts(text: string): AccountsState | null {
  let j: any
  try { j = JSON.parse(text) } catch { return null }
  if (!j || typeof j !== 'object') return null
  const out: AccountsState = { at: num(j.at), mode: str(j.mode, 16), ok: j.ok === true, accounts: [] }
  if (!out.ok) { out.message = str(j.message, 400); return out }
  out.realm = str(j.realm, 255)
  out.netbios = /^[A-Z0-9-]{1,15}$/.test(j.netbios) ? j.netbios : ''
  out.accounts = (Array.isArray(j.accounts) ? j.accounts : []).filter((a: any) => ID.test(a?.id)).slice(0, 50_000).map((a: any) => ({
    id: a.id, sid: /^S-1-5-21(-\d{1,10}){4}$/.test(a.sid) ? a.sid : '', sam: str(a.sam, 64), upn: str(a.upn, 320), mail: str(a.mail, 256), name: str(a.name, 256), enabled: a.enabled === true, mustChange: a.mustChange === true, lastLogon: num(a.lastLogon),
  }))
  if (Array.isArray(j.results)) out.results = j.results.filter((r: any) => ID.test(r?.id)).slice(0, 50_000).map((r: any) => ({ id: r.id, sam: str(r.sam, 64), ok: r.ok === true, error: str(r.error, 32), detail: str(r.detail, 200) }))
  return out
}
export async function readAccounts(): Promise<AccountsState | null> {
  try {
    const st = await fs.stat(cfg().sambaAccountsFile)
    if (!st.isFile() || st.size > 32 * 1024 * 1024) return null
    return parseAccounts(await fs.readFile(cfg().sambaAccountsFile, 'utf8'))
  } catch { return null }
}

// ---- état des vagues (ce nœud) ----
const storeFile = () => join(cfg().generatedDir, 'samba-waves.json')
export async function loadWaves(): Promise<WaveStore> {
  try {
    const j = JSON.parse(await fs.readFile(storeFile(), 'utf8'))
    return { waves: Array.isArray(j?.waves) ? j.waves : [] }
  } catch { return { waves: [] } }
}
let saving: Promise<void> = Promise.resolve()
export async function saveWaves(s: WaveStore): Promise<void> {
  const run = saving.then(async () => {
    const tmp = `${storeFile()}.tmp`
    await fs.writeFile(tmp, JSON.stringify(s) + '\n', { mode: 0o640 })
    await fs.rename(tmp, storeFile())
  })
  saving = run.catch(() => undefined)
  return run
}
export async function updateWave(id: string, fn: (w: Wave) => void): Promise<void> {
  const s = await loadWaves(), w = s.waves.find((x) => x.id === id)
  if (!w) return
  fn(w)
  await saveWaves(s)
}
export const newWave = (name: string, users: string[]): Wave => ({ id: randomUUID(), name, createdAt: Date.now(), users, mail: {} })

// ---- mot de passe temporaire : lisible et tapable (sans 0/O, 1/l/I), 4 groupes de 4, quatre catégories ; ~91 bits ----
const UP = 'ABCDEFGHJKLMNPQRSTUVWXYZ', LO = 'abcdefghijkmnopqrstuvwxyz', DG = '23456789'
export function genTempPassword(avoid: string[] = []): string {
  const all = UP + LO + DG
  const bad = avoid.map((a) => a.toLowerCase()).filter((a) => a.length >= 3)
  for (;;) {
    const c = Array.from({ length: 16 }, () => all[randomInt(all.length)]!)
    const pw = [0, 4, 8, 12].map((i) => c.slice(i, i + 4).join('')).join('-')
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /\d/.test(pw) && !bad.some((b) => pw.toLowerCase().includes(b))) return pw
  }
}

// ---- courriel ----
export function passwordMail(lang: 'fr' | 'en', a: { name: string; sam: string; upn: string; realm: string; netbios: string; password: string }): { subject: string; text: string } {
  const who = a.name || a.sam, login = a.upn || `${a.sam}@${a.realm}`
  if (lang === 'en') return {
    subject: `Your account for the ${a.realm} domain`,
    text: [`Hello ${who},`, '', `Your account in the new ${a.realm} domain is ready.`, '', `Sign-in name: ${login} (or ${a.netbios}\\${a.sam})`, `Temporary password: ${a.password}`, '',
      'You will have to choose a new password the first time you sign in. Do not share this temporary password with anyone; your IT department will never ask you for it.',
      '', 'This message was sent automatically.', ''].join('\r\n'),
  }
  return {
    subject: `Votre compte pour le domaine ${a.realm}`,
    text: [`Bonjour ${who},`, '', `Votre compte dans le nouveau domaine ${a.realm} est prêt.`, '', `Identifiant : ${login} (ou ${a.netbios}\\${a.sam})`, `Mot de passe temporaire : ${a.password}`, '',
      "Vous devrez choisir un nouveau mot de passe à la première ouverture de session. Ne communiquez ce mot de passe temporaire à personne : votre service informatique ne vous le demandera jamais.",
      '', 'Ce message a été envoyé automatiquement.', ''].join('\r\n'),
  }
}

/** Serveur d'envoi (celui des alertes) : un mot de passe ne part que par une connexion chiffrée au certificat vérifié. */
export function smtpForPasswords(c: AlertConfig): { ok: true } | { ok: false; reason: 'smtp_missing' | 'smtp_unencrypted' | 'smtp_unverified' } {
  const e = c.email
  if (!e.host || !ADDRESS_RE.test(e.from)) return { ok: false, reason: 'smtp_missing' }
  if (e.security === 'none') return { ok: false, reason: 'smtp_unencrypted' }
  if (!e.verifyCert) return { ok: false, reason: 'smtp_unverified' }
  return { ok: true }
}

/** Utilisateurs d'une vague sans adresse valide (prérequis de l'activation). */
export const missingMail = (w: Wave, acc: Map<string, Account>) => w.users.filter((id) => !ADDRESS_RE.test(acc.get(id)?.mail ?? ''))

// ---- opération en cours (une à la fois ; mots de passe en mémoire seulement) ----
export interface WaveJob { waveId: string; kind: 'activate' | 'resend' | 'deactivate'; phase: 'root' | 'mail' | 'done' | 'failed'; startedAt: number; total: number; sent: number; failed: number; message?: string }
let job: WaveJob | null = null
export const currentJob = (): WaveJob | null => job
export const jobRunning = () => !!job && (job.phase === 'root' || job.phase === 'mail')

async function waitRoot(mode: string, since: number, timeoutMs: number): Promise<AccountsState | null> {
  for (const t0 = Date.now(); Date.now() - t0 < timeoutMs;) {
    await new Promise((r) => setTimeout(r, 1000))
    const s = await readAccounts()
    if (s && s.at * 1000 >= since - 1000 && s.mode === mode) return s
  }
  return null
}

/** Lance l'activation (ou le renvoi) pour ces comptes ; rend la main tout de suite, l'interface suit l'état de l'opération. */
export function startActivation(w: Wave, kind: 'activate' | 'resend', users: Account[], realm: string, netbios: string, onDone: (j: WaveJob) => Promise<void>): WaveJob {
  const passwords = new Map(users.map((u) => [u.id, genTempPassword([u.sam, u.name])]))
  const j: WaveJob = { waveId: w.id, kind, phase: 'root', startedAt: Date.now(), total: users.length, sent: 0, failed: 0 }
  job = j
  void (async () => {
    try {
      const since = Date.now()
      await depositSambaRequest({ action: 'import', mode: 'activate', accounts: JSON.stringify({ users: users.map((u) => ({ id: u.id, password: passwords.get(u.id)! })) }) })
      const r = await waitRoot('activate', since, 10 * 60_000)
      if (!r || !r.ok) { j.phase = 'failed'; j.message = r?.message || 'root_timeout'; return }
      const okIds = new Set((r.results ?? []).filter((x) => x.ok).map((x) => x.id))
      if (kind === 'activate') await updateWave(w.id, (x) => { x.activatedAt = Date.now(); delete x.deactivatedAt })
      for (const u of users) if (!okIds.has(u.id)) { passwords.delete(u.id); j.failed++ }
      j.phase = 'mail'
      const c = await loadConfig(), e = c.email
      for (const u of users) {
        const pw = passwords.get(u.id)
        if (!pw) continue
        const m = passwordMail(c.lang === 'en' ? 'en' : 'fr', { name: u.name, sam: u.sam, upn: u.upn, realm, netbios, password: pw })
        let st: MailState
        try {
          await sendMail({ host: e.host, port: e.port, security: e.security, verifyCert: e.verifyCert, user: e.user || undefined, pass: plain(e.passEnc) || undefined, from: e.from, to: [u.mail],
            subject: m.subject, text: m.text, heloName: hostname().split('.')[0] })
          st = { at: Date.now(), ok: true }; j.sent++
        } catch (err: any) { st = { at: Date.now(), ok: false, detail: String(err?.message ?? err).slice(0, 120) }; j.failed++ }
        passwords.delete(u.id)
        await updateWave(w.id, (x) => { x.mail[u.id] = st })
      }
      j.phase = 'done'
    } catch (err: any) { j.phase = 'failed'; j.message = String(err?.message ?? err).slice(0, 200) } finally {
      passwords.clear()
      await onDone(j).catch(() => undefined)
    }
  })()
  return j
}

export function startDeactivation(w: Wave, onDone: (j: WaveJob) => Promise<void>): WaveJob {
  const j: WaveJob = { waveId: w.id, kind: 'deactivate', phase: 'root', startedAt: Date.now(), total: w.users.length, sent: 0, failed: 0 }
  job = j
  void (async () => {
    try {
      const since = Date.now()
      await depositSambaRequest({ action: 'import', mode: 'deactivate', accounts: JSON.stringify({ ids: w.users }) })
      const r = await waitRoot('deactivate', since, 10 * 60_000)
      if (!r || !r.ok) { j.phase = 'failed'; j.message = r?.message || 'root_timeout'; return }
      j.failed = (r.results ?? []).filter((x) => !x.ok).length
      await updateWave(w.id, (x) => { x.deactivatedAt = Date.now() })
      j.phase = 'done'
    } catch (err: any) { j.phase = 'failed'; j.message = String(err?.message ?? err).slice(0, 200) } finally { await onDone(j).catch(() => undefined) }
  })()
  return j
}

// ---- B5.2 : bascule des postes ----
export interface StagedComputer { id: string; sam: string; dns?: string; present: boolean; joined: boolean; os?: string; lastLogon?: number; stagedAt: number }
export interface ComputersState { at: number; mode: string; ok: boolean; message?: string; realm?: string; netbios?: string; computers: StagedComputer[]; results?: { id: string; sam?: string; ok: boolean; error?: string; dn?: string; created?: boolean }[] }
export function parseComputers(text: string): ComputersState | null {
  let j: any
  try { j = JSON.parse(text) } catch { return null }
  if (!j || typeof j !== 'object') return null
  const out: ComputersState = { at: num(j.at), mode: str(j.mode, 16), ok: j.ok === true, computers: [] }
  if (!out.ok) { out.message = str(j.message, 400); return out }
  out.realm = str(j.realm, 255); out.netbios = /^[A-Z0-9-]{1,15}$/.test(j.netbios) ? j.netbios : ''
  out.computers = (Array.isArray(j.computers) ? j.computers : []).filter((x: any) => ID.test(x?.id)).slice(0, 50_000).map((x: any) => ({
    id: x.id, sam: str(x.sam, 15), dns: str(x.dns, 255), present: x.present === true, joined: x.joined === true, os: str(x.os, 128), lastLogon: num(x.lastLogon), stagedAt: num(x.stagedAt) }))
  if (Array.isArray(j.results)) out.results = j.results.filter((r: any) => ID.test(r?.id)).slice(0, 1000).map((r: any) => ({ id: r.id, sam: str(r.sam, 15), ok: r.ok === true, error: str(r.error, 32), dn: str(r.dn, 512), created: r.created === true }))
  return out
}
export async function readComputers(): Promise<ComputersState | null> {
  try {
    const st = await fs.stat(cfg().sambaComputersFile)
    if (!st.isFile() || st.size > 16 * 1024 * 1024) return null
    return parseComputers(await fs.readFile(cfg().sambaComputersFile, 'utf8'))
  } catch { return null }
}
export const computersOpen = (w: Wave) => !!w.computersOpenedAt && !w.computersClosedAt && (w.computers?.length ?? 0) > 0

/** Mot de passe de jonction à usage unique (32 caractères, ~190 bits) : n'existe que le temps de la réponse au poste. */
export function genJoinPassword(): string {
  const all = UP + LO + DG + 'abcdefghjkmnpqrstuvwxyz'
  for (;;) {
    const pw = Array.from({ length: 32 }, () => all[randomInt(all.length)]!).join('')
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /\d/.test(pw)) return pw
  }
}

/** Les préparations passent une à une : une seule demande root à la fois, et les postes qui démarrent ensemble attendent leur tour. */
let stageChain: Promise<unknown> = Promise.resolve()
let stageWaiting = 0
export const STAGE_MAX_WAITING = 20
export function stageSerial<T>(fn: () => Promise<T>): Promise<T> | null {
  if (stageWaiting >= STAGE_MAX_WAITING) return null
  stageWaiting++
  const run = stageChain.then(fn, fn)
  stageChain = run.catch(() => undefined).finally(() => { stageWaiting-- })
  return run
}
export async function waitComputers(mode: string, since: number, timeoutMs: number): Promise<ComputersState | null> {
  for (const t0 = Date.now(); Date.now() - t0 < timeoutMs;) {
    await new Promise((r) => setTimeout(r, 500))
    const s = await readComputers()
    if (s && s.at * 1000 >= since - 1000 && s.mode === mode) return s
  }
  return null
}

/** objectSid texte (S-1-5-21-…) → filtre LDAP échappé octet par octet ; null si la forme est fausse. */
export function sidFilter(sid: string): string | null {
  const m = /^S-1-(\d+)((?:-\d+){1,15})$/.exec(sid)
  if (!m) return null
  const subs = m[2]!.slice(1).split('-').map(Number), auth = Number(m[1])
  if (auth > 0xffffffffffff || subs.some((x) => !Number.isInteger(x) || x < 0 || x > 0xffffffff)) return null
  const b = Buffer.alloc(8 + 4 * subs.length)
  b[0] = 1; b[1] = subs.length; b.writeUIntBE(auth, 2, 6)
  subs.forEach((x, i) => b.writeUInt32LE(x, 8 + 4 * i))
  return `(objectSid=${[...b].map((x) => `\\${x.toString(16).padStart(2, '0')}`).join('')})`
}
