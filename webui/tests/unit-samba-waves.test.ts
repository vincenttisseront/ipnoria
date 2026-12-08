// B5.1 — vagues : mot de passe temporaire (forme lisible, quatre catégories, jamais le nom du compte, accepté par root), courriel (FR / EN,
// identifiants, aucun autre secret), exigences du serveur d'envoi (chiffré ET certificat vérifié), état publié par root assaini, membres sans
// adresse, routes de vagues permises sur un secondaire et rien d'autre.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { DEFAULT_CONFIG } from '../server/utils/alert-config'
import { genTempPassword, missingMail, parseAccounts, passwordMail, smtpForPasswords, type Account } from '../server/utils/samba-waves'

describe('mot de passe temporaire', () => {
  it('quatre groupes de quatre, lisibles, quatre catégories, aléatoires', () => {
    const seen = new Set<string>()
    for (let i = 0; i < 500; i++) {
      const p = genTempPassword()
      expect(p).toMatch(/^[A-HJ-NP-Za-km-z2-9]{4}(-[A-HJ-NP-Za-km-z2-9]{4}){3}$/)
      expect(p).toMatch(/[A-Z]/); expect(p).toMatch(/[a-z]/); expect(p).toMatch(/\d/)
      expect(p).not.toMatch(/[0O1lI]/)
      seen.add(p)
    }
    expect(seen.size).toBe(500)
  })
  it('jamais le nom du compte (règle de complexité du domaine) ; forme acceptée par root (12 à 128 caractères imprimables)', () => {
    for (let i = 0; i < 300; i++) {
      const p = genTempPassword(['abc', 'Jean Dupont'])
      expect(p.toLowerCase()).not.toContain('abc')
      expect(p).toMatch(/^[\x21-\x7e]{12,128}$/)
    }
  })
})

describe('courriel', () => {
  const a = { name: 'Alice Dupont', sam: 'adupont', upn: 'alice.dupont@new.example.test', realm: 'new.example.test', netbios: 'NEWDOM', password: 'Kx7m-Pq4r-Zt9w-Hn3c' }
  it('français : identifiants, mot de passe temporaire, changement à la première ouverture de session', () => {
    const m = passwordMail('fr', a)
    expect(m.subject).toBe('Votre compte pour le domaine new.example.test')
    for (const x of ['Bonjour Alice Dupont', 'alice.dupont@new.example.test', 'NEWDOM\\adupont', 'Mot de passe temporaire : Kx7m-Pq4r-Zt9w-Hn3c', 'première ouverture de session']) expect(m.text).toContain(x)
    expect(m.subject).not.toContain(a.password)
  })
  it('anglais ; sans UPN, identifiant construit dans le domaine', () => {
    const m = passwordMail('en', { ...a, upn: '', name: '' })
    expect(m.text).toContain('Hello adupont'); expect(m.text).toContain('adupont@new.example.test'); expect(m.text).toContain('Temporary password: Kx7m-Pq4r-Zt9w-Hn3c')
  })
})

describe('serveur d\'envoi', () => {
  const e = (o: Partial<typeof DEFAULT_CONFIG.email>) => ({ ...DEFAULT_CONFIG, email: { ...DEFAULT_CONFIG.email, host: 'smtp.example.test', from: 'it@example.test', security: 'starttls' as const, verifyCert: true, ...o } })
  it('chiffré ET certificat vérifié, sinon refus motivé', () => {
    expect(smtpForPasswords(e({}))).toEqual({ ok: true })
    expect(smtpForPasswords(e({ security: 'tls' }))).toEqual({ ok: true })
    expect(smtpForPasswords(e({ host: '' }))).toEqual({ ok: false, reason: 'smtp_missing' })
    expect(smtpForPasswords(e({ from: 'pas-une-adresse' }))).toEqual({ ok: false, reason: 'smtp_missing' })
    expect(smtpForPasswords(e({ security: 'none' }))).toEqual({ ok: false, reason: 'smtp_unencrypted' })
    expect(smtpForPasswords(e({ verifyCert: false }))).toEqual({ ok: false, reason: 'smtp_unverified' })
  })
})

describe('état publié par root', () => {
  it('assaini : identifiants invalides écartés, tailles bornées, types forcés', () => {
    const s = parseAccounts(JSON.stringify({ at: 5, mode: 'activate', ok: true, realm: 'r.test', accounts: [
      { id: 'a'.repeat(32), sam: 'x'.repeat(500), upn: 'u', mail: 'm@x.test', name: 'N', enabled: 'oui', mustChange: true, lastLogon: 'x' },
      { id: '../../etc', sam: 'pirate' }], results: [{ id: 'a'.repeat(32), ok: true, password: 'jamais' }, { id: 'zz', ok: true }] }))!
    expect(s.accounts).toHaveLength(1)
    expect(s.accounts[0]).toMatchObject({ enabled: false, mustChange: true, lastLogon: 0 })
    expect(s.accounts[0]!.sam).toHaveLength(64)
    expect(s.results).toEqual([{ id: 'a'.repeat(32), sam: '', ok: true, error: '', detail: '' }])
    expect(JSON.stringify(s)).not.toContain('jamais')
    expect(parseAccounts('{"ok":false,"mode":"activate","message":"échec"}')).toMatchObject({ ok: false, message: 'échec', accounts: [] })
    expect(parseAccounts('pas du json')).toBeNull()
  })
  it('membres sans adresse valide', () => {
    const acc = new Map<string, Account>([['a'.repeat(32), { id: 'a'.repeat(32), sam: 'a', upn: '', mail: 'a@x.test', name: '', enabled: false, mustChange: true, lastLogon: 0 }],
      ['b'.repeat(32), { id: 'b'.repeat(32), sam: 'b', upn: '', mail: 'pas une adresse', name: '', enabled: false, mustChange: true, lastLogon: 0 }]])
    expect(missingMail({ id: 'w', name: 'w', createdAt: 0, users: ['a'.repeat(32), 'b'.repeat(32), 'c'.repeat(32)], mail: {} }, acc)).toEqual(['b'.repeat(32), 'c'.repeat(32)])
  })
})

describe('routeur', () => {
  it('routes des vagues permises sur un secondaire (dépôts et état local seulement), rien d\'autre sous le préfixe', () => {
    const src = readFileSync(join(__dirname, '../server/utils/router.ts'), 'utf8')
    expect(src).toContain("'/samba/migration/accounts/refresh', '/samba/migration/waves'])")
    expect(src).toContain("const REPLICA_WRITABLE_PREFIX = ['/samba/migration/waves/']")
    expect(src).toMatch(/REPLICA_WRITABLE_PREFIX\.some\(\(p\) => path\.startsWith\(p\) && !path\.slice\(p\.length\)\.includes\('\.\.'\)\)/)
  })
})
