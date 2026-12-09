// Options DHCP du domaine hébergé : valeurs par défaut sous les options globales et celles de l'étendue.
import { describe, expect, it } from 'vitest'
import { KEA_DEFAULTS, hostedDhcpDefaults, renderKea } from '~~/server/utils/render'
import type { HostedDhcp, KeaScope } from '~~/server/utils/render'
import { hostedNets } from '~~/server/utils/samba'

const hosted: HostedDhcp = { realm: 'LAB.Example.TEST', nets: ['192.0.2.0/24', '198.51.100.0/24'], controllers: ['192.0.2.10', '198.51.100.10'] }
const scope = (id: number, cidr: string, options: KeaScope['options'] = {}): KeaScope => ({ id, cidr, enabled: true, leaseTime: 3600, options, pools: [{ start: cidr.replace('0/24', '100'), end: cidr.replace('0/24', '200') }], reservations: [] })
const opts = (conf: string, cidr: string) => Object.fromEntries((JSON.parse(conf).Dhcp4.subnet4.find((x: any) => x.subnet === cidr)['option-data'] as any[]).map((o) => [o.name, o.data]))

describe('options DHCP du domaine hébergé', () => {
  it('ne change rien tant que le réglage est coupé', () => {
    const c = renderKea(KEA_DEFAULTS, [scope(1, '192.0.2.0/24')], [], hosted)
    expect(opts(c, '192.0.2.0/24')).toEqual({})
  })
  it('donne le nom et le suffixe aux seules étendues du domaine', () => {
    const c = renderKea({ ...KEA_DEFAULTS, hostedDomain: true }, [scope(1, '192.0.2.0/25'), scope(2, '203.0.113.0/24')], [], hosted)
    expect(opts(c, '192.0.2.0/25')).toEqual({ 'domain-name': 'lab.example.test', 'domain-search': 'lab.example.test' })
    expect(opts(c, '203.0.113.0/24')).toEqual({})
  })
  it("l'heure des contrôleurs est un choix à part", () => {
    const c = renderKea({ ...KEA_DEFAULTS, hostedDomain: true, hostedNtp: true }, [scope(1, '198.51.100.0/24')], [], hosted)
    expect(opts(c, '198.51.100.0/24')['ntp-servers']).toBe('192.0.2.10, 198.51.100.10')
  })
  it("les options globales et celles de l'étendue passent avant", () => {
    const k = { ...KEA_DEFAULTS, hostedDomain: true, hostedNtp: true, globalOptions: { domainName: 'global.example.test', ntpServers: ['192.0.2.1'] } }
    const c = renderKea(k, [scope(1, '192.0.2.0/24', { domainName: 'scope.example.test' })], [], hosted)
    const o = opts(c, '192.0.2.0/24')
    expect(o['domain-name']).toBe('scope.example.test'); expect(o['ntp-servers']).toBe('192.0.2.1'); expect(o['domain-search']).toBe('lab.example.test')
  })
  it('sans domaine hébergé, aucune valeur ; IPv6 et réseaux invalides ignorés', () => {
    expect(hostedDhcpDefaults(null, '192.0.2.0/24', true)).toEqual({})
    expect(hostedDhcpDefaults(hosted, 'pas-un-cidr', true)).toEqual({})
    expect(hostedDhcpDefaults({ ...hosted, nets: ['2001:db8::/32', 'x'] }, '192.0.2.0/24', true)).toEqual({})
  })
  it('regroupe les réseaux du premier contrôleur et des membres', () => {
    expect(hostedNets(null)).toEqual([])
    expect(hostedNets({ nets: ['192.0.2.0/24'], members: [{ nets: ['192.0.2.0/24', '198.51.100.0/24'] }] } as any)).toEqual(['192.0.2.0/24', '198.51.100.0/24'])
  })
})
