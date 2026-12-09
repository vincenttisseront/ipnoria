<script setup lang="ts">
import { prune } from '~/composables/useRole'
const { t } = useT(); const api = useApi(); const toast = useToast()
const { canWrite, isAdmin } = useRole()
const tab = useHashTab('scopes', ['scopes', 'ranges', 'classes', 'leases', 'settings', 'deploy'])
const tabs = computed(() => [{ label: t('dhcp.scopes'), value: 'scopes', icon: 'i-lucide-server' }, { label: t('dhcp.ranges'), value: 'ranges', icon: 'i-lucide-bookmark' }, { label: t('dhcp.classes'), value: 'classes', icon: 'i-lucide-filter' }, { label: t('dhcp.leases'), value: 'leases', icon: 'i-lucide-clock' }, { label: t('dhcp.settings'), value: 'settings', icon: 'i-lucide-sliders-horizontal' }, { label: t('apply.title'), value: 'deploy', icon: 'i-lucide-rocket' }])
const { data: scopes, refresh: refreshScopes } = await useFetch<any>('/api/dhcp/scopes')
const { data: subnets } = await useFetch<any>('/api/ipam/subnets')
const free = computed(() => (subnets.value?.items ?? []).filter((s: any) => s.family === 4 && !s.has_dhcp).map((s: any) => ({ label: `${s.cidr} — ${s.name}${s.space_id !== 1 ? ' (' + s.space + ')' : ''}`, value: s.id })))
const scopeOptions = computed(() => (scopes.value?.items ?? []).map((s: any) => ({ label: `${s.cidr} — ${s.name ?? s.subnet_name}`, value: s.id })))
const sel = ref<number | null>(null)
watch(scopes, (s) => { if (sel.value === null && s?.items?.length) sel.value = s.items[0].id }, { immediate: true })
useQueryId('scope', (id) => { sel.value = id })

const scopeCols = computed(() => [{ key: 'cidr', label: 'CIDR', kind: 'mono' }, { key: 'name', label: t('common.name') }, { key: 'lease_time', label: t('dhcp.lease_time'), kind: 'num' }, { key: 'enabled', label: t('common.enabled'), kind: 'bool' }, { key: 'pools', label: t('dhcp.pools'), kind: 'num' }, { key: 'reservations', label: t('dhcp.reservations'), kind: 'num' },
  { key: 'options.routers', label: t('dhcp.routers'), kind: 'list' }, { key: 'options.dnsServers', label: 'DNS', kind: 'list' }])
const scopeFields = computed(() => [
  { key: 'subnet_id', label: t('ipam.subnet'), type: 'select', required: true, createOnly: true, options: free.value, default: free.value[0]?.value, hint: t('dhcp.subnet_hint') },
  { key: 'name', label: t('common.name'), type: 'text' }, { key: 'lease_time', label: t('dhcp.lease_time'), type: 'number', default: 86400, hint: t('dhcp.lease_hint') }, { key: 'enabled', label: t('common.enabled'), type: 'switch', default: true },
  { key: 'options.routers', label: t('dhcp.routers'), type: 'list', hint: t('common.list_hint') }, { key: 'options.dnsServers', label: t('dhcp.dns_servers'), type: 'list', hint: t('common.list_hint') },
  { key: 'options.domainName', label: t('dhcp.domain_name'), type: 'text', placeholder: 'corp.example.com' }, { key: 'options.domainSearch', label: t('dhcp.domain_search'), type: 'list' },
  { key: 'options.ntpServers', label: t('dhcp.ntp'), type: 'list' }, { key: 'options.tftpServer', label: t('dhcp.tftp'), type: 'text' }, { key: 'options.bootFile', label: t('dhcp.boot_file'), type: 'text' },
] as any[])
const scopeBody = (b: any) => ({ ...b, options: prune(b.options) ?? {} })

const poolCols = computed(() => [{ key: 'start_ip', label: t('dhcp.start'), kind: 'mono' }, { key: 'end_ip', label: t('dhcp.end'), kind: 'mono' }])
const poolFields = computed(() => [{ key: 'start', label: t('dhcp.start'), type: 'text', required: true, mono: true }, { key: 'end', label: t('dhcp.end'), type: 'text', required: true, mono: true }] as any[])
const resCols = computed(() => [{ key: 'mac', label: 'MAC', kind: 'mono' }, { key: 'ip', label: 'IP', kind: 'mono' }, { key: 'hostname', label: t('ipam.hostname') }, { key: 'description', label: t('common.description') }])
const resFields = computed(() => [{ key: 'mac', label: 'MAC', type: 'text', required: true, mono: true, placeholder: 'aa:bb:cc:dd:ee:ff' }, { key: 'ip', label: 'IP', type: 'text', required: true, mono: true }, { key: 'hostname', label: t('ipam.hostname'), type: 'text' }, { key: 'description', label: t('common.description'), type: 'text' }] as any[])

const classCols = computed(() => [{ key: 'name', label: t('common.name'), kind: 'mono' }, { key: 'kind', label: t('dhcp.cl_kind') }, { key: 'match', label: t('dhcp.cl_match'), kind: 'mono' }, { key: 'action', label: t('dhcp.cl_action') }, { key: 'option43', label: t('dhcp.cl_opt43'), kind: 'mono' }, { key: 'enabled', label: t('common.enabled'), kind: 'bool' }])
const classFields = computed(() => [
  { key: 'name', label: t('common.name'), type: 'text', required: true, mono: true, hint: t('dhcp.cl_name_hint') },
  { key: 'kind', label: t('dhcp.cl_kind'), type: 'select', required: true, options: [{ label: t('dhcp.cl_vendor'), value: 'vendor' }, { label: t('dhcp.cl_user'), value: 'user' }, { label: t('dhcp.cl_mac'), value: 'mac' }], default: 'vendor' },
  { key: 'match', label: t('dhcp.cl_match'), type: 'text', required: true, mono: true, hint: t('dhcp.cl_match_hint') },
  { key: 'action', label: t('dhcp.cl_action'), type: 'select', options: [{ label: t('dhcp.cl_assign'), value: 'assign' }, { label: t('dhcp.cl_drop'), value: 'drop' }], default: 'assign', hint: t('dhcp.cl_action_hint') },
  { key: 'option43', label: t('dhcp.cl_opt43'), type: 'text', mono: true, hint: t('dhcp.cl_opt43_hint') },
  { key: 'tftp_server', label: t('dhcp.tftp'), type: 'text' }, { key: 'boot_file', label: t('dhcp.boot_file'), type: 'text' },
  { key: 'enabled', label: t('common.enabled'), type: 'switch', default: true }, { key: 'comment', label: t('common.description'), type: 'text' },
] as any[])
const classBody = (b: any) => ({ ...b, option43: b.option43 || null, tftp_server: b.tftp_server || null, boot_file: b.boot_file || null, comment: b.comment || null })

const { data: leases, refresh: refreshLeases, pending: leasesPending } = await useFetch<any>('/api/dhcp/leases')
const { dateTime } = useFmt()
const leaseCols = computed(() => [
  { key: 'ip', label: 'IP', kind: 'mono' }, { key: 'mac', label: 'MAC', kind: 'mono' }, { key: 'hostname', label: t('ipam.hostname') },
  { key: 'network', label: t('ipam.network'), kind: 'mono' }, { key: 'expire', label: t('dhcp.expires'), fmt: (v: string) => (v ? dateTime(v) : '') },
  { key: 'reservation_id', label: t('dhcp.lease_status'), fmt: (v: number | null) => (v ? t('dhcp.lease_reserved') : t('dhcp.lease_dynamic')) },
])
const reserving = ref<string | null>(null)
async function reserveLease(row: any) {
  reserving.value = row.ip
  try {
    await api.call('POST', '/dhcp/leases/reserve', { ip: row.ip })
    toast.add({ title: t('dhcp.lease_reserve_ok', { ip: row.ip }), color: 'success', icon: 'i-lucide-check' })
    await refreshLeases()
  } catch { /* message déjà affiché */ } finally { reserving.value = null }
}
const canReserve = (r: any) => canWrite.value && !r.reservation_id && !!r.mac && !!r.scope_id

// Paramètres globaux (administrateur)
const { data: ds, refresh: refreshDs } = await useFetch<any>('/api/dhcp/settings')
const f = reactive<any>({ interfaces: '', ddns: false, hostedDomain: false, hostedNtp: false, type: 'postgresql', name: '', user: '', host: '', password: '', routers: '', dnsServers: '', domainName: '', ntpServers: '' })
const sErr = ref('')
watch(ds, (s) => { if (!s) return; f.interfaces = (s.interfaces ?? []).join(', '); f.ddns = s.ddns; f.hostedDomain = !!s.hostedDomain; f.hostedNtp = !!s.hostedNtp; f.type = s.lease.type; f.name = s.lease.name; f.user = s.lease.user ?? ''; f.host = s.lease.host ?? ''; const g = s.globalOptions ?? {}; f.routers = (g.routers ?? []).join(', '); f.dnsServers = (g.dnsServers ?? []).join(', '); f.domainName = g.domainName ?? ''; f.ntpServers = (g.ntpServers ?? []).join(', ') }, { immediate: true })
const split = (v: string) => String(v ?? '').split(/[,\s]+/).filter(Boolean)
async function saveSettings() {
  sErr.value = ''
  try {
    await api.call('PUT', '/dhcp/settings', { interfaces: split(f.interfaces), ddns: f.ddns, hostedDomain: f.hostedDomain, hostedNtp: f.hostedNtp && f.hostedDomain, lease: prune({ type: f.type, name: f.name, user: f.user, host: f.host, password: f.password }), globalOptions: prune({ routers: split(f.routers), dnsServers: split(f.dnsServers), domainName: f.domainName, ntpServers: split(f.ntpServers) }) ?? {} })
    f.password = ''; toast.add({ title: t('common.saved'), color: 'success', icon: 'i-lucide-check' }); await refreshDs()
  } catch (e: any) { sErr.value = e.info?.message ?? t('err.internal') }
}
</script>

<template>
  <div class="flex flex-col gap-3">
    <UTabs v-model="tab" :items="tabs" :content="false" :aria-label="t('nav.dhcp')" />
    <ResourceTable v-if="tab === 'scopes'" endpoint="/dhcp/scopes" :columns="scopeCols" :fields="scopeFields" :can-write="canWrite" create-url="/dhcp/scopes" :update-url="(r: any) => `/dhcp/scopes/${r.id}`" :delete-url="(r: any) => `/dhcp/scopes/${r.id}`" :delete-name="(r: any) => r.cidr" :create-label="t('dhcp.add_scope')" :transform="scopeBody" @changed="refreshScopes" />
    <div v-else-if="tab === 'ranges'" class="flex flex-col gap-3">
      <USelect v-model="sel" :items="scopeOptions" class="w-80" :aria-label="t('dhcp.scope')" />
      <div v-if="sel" :key="sel" class="grid gap-4 lg:grid-cols-2">
        <UCard><template #header><span class="font-medium">{{ t('dhcp.pools') }}</span></template>
          <ResourceTable :endpoint="`/dhcp/scopes/${sel}`" items-key="pools" :columns="poolCols" :fields="poolFields" :can-write="canWrite" :create-url="`/dhcp/scopes/${sel}/pools`" :delete-url="(r: any) => `/dhcp/pools/${r.id}`" :delete-name="(r: any) => `${r.start_ip} – ${r.end_ip}`" :create-label="t('dhcp.add_pool')" @changed="refreshScopes" /></UCard>
        <UCard><template #header><span class="font-medium">{{ t('dhcp.reservations') }}</span></template>
          <ResourceTable :endpoint="`/dhcp/scopes/${sel}`" items-key="reservations" :columns="resCols" :fields="resFields" :can-write="canWrite" :create-url="`/dhcp/scopes/${sel}/reservations`" :delete-url="(r: any) => `/dhcp/reservations/${r.id}`" :delete-name="(r: any) => `${r.mac} → ${r.ip}`" :create-label="t('dhcp.add_reservation')" @changed="refreshScopes" /></UCard>
      </div>
      <p v-else class="text-sm text-muted">{{ t('dhcp.no_scope') }}</p>
    </div>
    <div v-else-if="tab === 'classes'" class="flex flex-col gap-3">
      <p class="text-sm text-muted">{{ t('dhcp.cl_help') }}</p>
      <ResourceTable endpoint="/dhcp/classes" :columns="classCols" :fields="classFields" :can-write="canWrite" create-url="/dhcp/classes" :update-url="(r: any) => `/dhcp/classes/${r.id}`" :delete-url="(r: any) => `/dhcp/classes/${r.id}`" :delete-name="(r: any) => r.name" :create-label="t('dhcp.cl_add')" :transform="classBody" />
    </div>
    <div v-else-if="tab === 'leases'" class="flex flex-col gap-3">
      <UAlert v-if="!leases?.available" color="neutral" variant="subtle" icon="i-lucide-info" :title="t('dhcp.leases_unavailable')" />
      <DenseTable :rows="leases?.items ?? []" :columns="leaseCols" :loading="leasesPending" export-name="dhcp-baux">
        <template #cell-reservation_id="{ row }">
          <UBadge v-if="row.reservation_id" color="success" variant="subtle" size="sm">{{ t('dhcp.lease_reserved') }}</UBadge>
          <span v-else class="text-muted">{{ t('dhcp.lease_dynamic') }}</span>
        </template>
        <template v-if="canWrite" #actions="{ row }">
          <UButton size="xs" color="neutral" variant="ghost" icon="i-lucide-bookmark-plus" :loading="reserving === row.ip" :disabled="!canReserve(row) || reserving !== null"
            :aria-label="t('dhcp.lease_reserve')" :title="row.reservation_id ? t('dhcp.lease_reserved') : !row.mac ? t('dhcp.lease_no_mac') : t('dhcp.lease_reserve')" @click="reserveLease(row)" />
        </template>
      </DenseTable>
    </div>
    <UCard v-else-if="tab === 'settings'" class="max-w-3xl">
      <form class="grid gap-3 md:grid-cols-2" @submit.prevent="saveSettings">
        <UAlert v-if="sErr" class="md:col-span-2" color="error" variant="subtle" icon="i-lucide-triangle-alert" :title="sErr" />
        <UFormField :label="t('dhcp.interfaces')" :help="t('dhcp.interfaces_hint')"><UInput v-model="f.interfaces" class="w-full font-mono" :disabled="!isAdmin" /></UFormField>
        <UFormField :label="t('dhcp.ddns')" :help="t('dhcp.ddns_hint')"><USwitch v-model="f.ddns" :disabled="!isAdmin" /></UFormField>
        <UFormField :label="t('dhcp.hosted_domain')" :help="t('dhcp.hosted_domain_hint')"><USwitch v-model="f.hostedDomain" :disabled="!isAdmin" /></UFormField>
        <UFormField v-if="f.hostedDomain" :label="t('dhcp.hosted_ntp')" :help="t('dhcp.hosted_ntp_hint')"><USwitch v-model="f.hostedNtp" :disabled="!isAdmin" /></UFormField>
        <UFormField :label="t('dhcp.backend')"><USelect v-model="f.type" :items="[{ label: 'PostgreSQL', value: 'postgresql' }, { label: t('dhcp.memfile'), value: 'memfile' }]" class="w-full" :disabled="!isAdmin" /></UFormField>
        <UFormField :label="t('dhcp.db_name')"><UInput v-model="f.name" class="w-full font-mono" :disabled="!isAdmin" /></UFormField>
        <template v-if="f.type === 'postgresql'">
          <UFormField :label="t('dhcp.db_user')"><UInput v-model="f.user" class="w-full font-mono" :disabled="!isAdmin" /></UFormField>
          <UFormField :label="t('dhcp.db_host')"><UInput v-model="f.host" class="w-full font-mono" :disabled="!isAdmin" /></UFormField>
          <UFormField :label="t('dhcp.db_password')" :help="ds?.lease?.passwordSet ? t('dhcp.password_set') : ''"><UInput v-model="f.password" type="password" autocomplete="new-password" class="w-full" :disabled="!isAdmin" /></UFormField>
        </template>
        <p class="md:col-span-2 text-sm font-medium pt-2">{{ t('dhcp.global_options') }}</p>
        <UFormField :label="t('dhcp.routers')"><UInput v-model="f.routers" class="w-full font-mono" :disabled="!isAdmin" /></UFormField>
        <UFormField :label="t('dhcp.dns_servers')"><UInput v-model="f.dnsServers" class="w-full font-mono" :disabled="!isAdmin" /></UFormField>
        <UFormField :label="t('dhcp.domain_name')"><UInput v-model="f.domainName" class="w-full font-mono" :disabled="!isAdmin" /></UFormField>
        <UFormField :label="t('dhcp.ntp')"><UInput v-model="f.ntpServers" class="w-full font-mono" :disabled="!isAdmin" /></UFormField>
        <div class="md:col-span-2 flex justify-end"><UButton v-if="isAdmin" type="submit" :label="t('common.save')" /></div>
      </form>
    </UCard>
    <ConfigApply v-else />
  </div>
</template>
