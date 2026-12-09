// Sélecteur de réseaux clients : le composant garde les réseaux saisis à la main, et la page ne contient plus de cases en ligne
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { parse, compileScript } from '@vue/compiler-sfc'

const src = (f: string) => readFileSync(new URL(`../app/${f}`, import.meta.url), 'utf8')
describe('NetsPickerButton', () => {
  const c = src('components/NetsPickerButton.vue')
  it('compile et expose filtre, tout sélectionner, tout désélectionner', () => {
    const { descriptor, errors } = parse(c)
    expect(errors).toHaveLength(0)
    expect(() => compileScript(descriptor, { id: 'np' })).not.toThrow()
    for (const id of ['nets-pick-open', 'nets-pick-filter', 'nets-pick-all', 'nets-pick-none', 'nets-pick-apply']) expect(c).toContain(`data-test="${id}"`)
  })
  it('« tout sélectionner » agit sur la liste filtrée ; les réseaux hors IPAM sont conservés', () => {
    expect(c).toContain('setMany(shown, true)')
    expect(c).toContain('const manual = current.value.filter((c) => !known.has(c))')
  })
  it('n\'utilise que des fenêtres personnalisées', () => {
    expect(c).not.toMatch(/\b(confirm|alert|prompt)\s*\(/)
  })
  it('la page l\'utilise aux deux endroits, sans cases en ligne', () => {
    const p = src('pages/samba.vue')
    expect(p).toContain('<NetsPickerButton v-model="form.nets"')
    expect(p).toContain('<NetsPickerButton v-model="netsEdit"')
    expect(p).not.toContain('samba-form-nets-pick"><UCheckbox')
  })
})
