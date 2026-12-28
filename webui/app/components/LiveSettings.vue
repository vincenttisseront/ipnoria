<script setup lang="ts">
// Réglage de l'application en direct (administrateur, commun au cluster). « only » : un seul domaine, pour l'écran du filtrage.
const props = defineProps<{ only?: 'filter' | 'addresses' }>()
const { t } = useT(); const api = useApi(); const toast = useToast(); const { isAdmin } = useRole()
const { data, refresh } = useFetch<any>('/api/system/live', { key: 'live-settings', server: false, lazy: true, default: () => null })
const parts = computed(() => (props.only ? [props.only] : ['filter', 'addresses'] as const))
const levels = computed(() => ['off', 'admin', 'operator', 'all'].map((value) => ({ label: t(`live.level.${value}`), value })))
const busy = ref(false)
async function set(part: string, v: string) {
  busy.value = true
  try { await api.call('PUT', '/system/live', { filter: data.value.filter, addresses: data.value.addresses, [part]: v }); toast.add({ title: t('common.saved'), color: 'success', icon: 'i-lucide-check' }) }
  catch (e: any) { toast.add({ title: e.info?.message ?? t('err.internal'), color: 'error', icon: 'i-lucide-triangle-alert' }) } finally { await refresh(); busy.value = false }
}
</script>

<template>
  <div class="flex flex-col gap-3" data-test="live-settings">
    <p v-if="!only" class="text-sm text-muted">{{ t('live.desc') }}</p>
    <UFormField v-for="p in parts" :key="p" :label="t(`live.set.${p}`)" :help="t(`live.help.${p}`)">
      <USelect :model-value="data?.[p]" :items="levels" class="w-full" :loading="busy" :disabled="!isAdmin || !data || busy" :aria-label="t(`live.set.${p}`)" @update:model-value="(v: any) => set(p, v)" />
    </UFormField>
    <p v-if="!only" class="text-xs text-muted">{{ t('live.not') }}</p>
  </div>
</template>
