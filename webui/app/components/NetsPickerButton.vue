<script setup lang="ts">
// Choix de réseaux IPv4 parmi les sous-réseaux de l'IPAM : bouton + puces des réseaux retenus, fenêtre avec filtre,
// « tout sélectionner » (sur la liste filtrée) et « tout désélectionner ». Les réseaux saisis à la main (hors IPAM) sont conservés.
const props = defineProps<{ modelValue: string; disabled?: boolean }>()
const emit = defineEmits<{ 'update:modelValue': [string] }>()
const { t } = useT()
const { data } = useFetch<any>('/api/ipam/subnets')
const all = computed<{ cidr: string; name: string }[]>(() => {
  const seen = new Set<string>()
  return (data.value?.items ?? []).filter((s: any) => s.family === 4 && typeof s.cidr === 'string' && !seen.has(s.cidr) && seen.add(s.cidr)).map((s: any) => ({ cidr: s.cidr, name: s.name ?? '' }))
})
const split = (v: string) => v.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean)
const current = computed(() => split(props.modelValue))
const open = ref(false)
const q = ref('')
const picked = ref<Set<string>>(new Set())
const shown = computed(() => { const f = q.value.trim().toLowerCase(); return f ? all.value.filter((n) => n.cidr.includes(f) || n.name.toLowerCase().includes(f)) : all.value })
function start() { picked.value = new Set(current.value); q.value = ''; open.value = true }
const setMany = (list: { cidr: string }[], on: boolean) => { const s = new Set(picked.value); for (const n of list) on ? s.add(n.cidr) : s.delete(n.cidr); picked.value = s }
const toggle = (c: string, on: boolean) => setMany([{ cidr: c }], on)
function apply() {
  const known = new Set(all.value.map((n) => n.cidr))
  const manual = current.value.filter((c) => !known.has(c))   // saisis à la main, hors IPAM : gardés
  emit('update:modelValue', [...manual, ...all.value.filter((n) => picked.value.has(n.cidr)).map((n) => n.cidr)].join(', '))
  open.value = false
}
</script>

<template>
  <div class="mt-2 flex flex-wrap items-center gap-2">
    <UButton size="sm" color="neutral" variant="outline" icon="i-lucide-list-checks" :label="t('samba.np_pick')" :disabled="disabled || !all.length" data-test="nets-pick-open" @click="start" />
    <UBadge v-for="c in current" :key="c" color="neutral" variant="subtle" class="font-mono" :label="c" />
    <span v-if="!current.length" class="text-xs text-dimmed">{{ t('samba.np_none_selected') }}</span>
  </div>
  <UModal v-model:open="open" :title="t('samba.np_title')" :description="t('samba.np_desc')">
    <template #body>
      <div class="flex flex-col gap-3">
        <UInput v-model="q" icon="i-lucide-search" :placeholder="t('samba.np_filter')" autocomplete="off" data-test="nets-pick-filter" />
        <div class="flex flex-wrap items-center gap-2">
          <UButton size="xs" color="neutral" variant="outline" :label="q ? t('samba.np_all_filtered') : t('samba.np_all')" data-test="nets-pick-all" @click="setMany(shown, true)" />
          <UButton size="xs" color="neutral" variant="outline" :label="t('samba.np_none')" data-test="nets-pick-none" @click="setMany(all, false)" />
          <span class="text-xs text-dimmed ml-auto">{{ t('samba.np_count', { n: picked.size, total: all.length }) }}</span>
        </div>
        <ul class="max-h-80 overflow-auto rounded-md border border-default divide-y divide-default" data-test="nets-pick-list">
          <li v-for="n in shown" :key="n.cidr" class="px-3 py-1.5">
            <UCheckbox :model-value="picked.has(n.cidr)" @update:model-value="toggle(n.cidr, !!$event)">
              <template #label><span class="font-mono text-sm">{{ n.cidr }}</span> <span class="text-muted text-sm">{{ n.name }}</span></template>
            </UCheckbox>
          </li>
          <li v-if="!shown.length" class="px-3 py-3 text-sm text-dimmed">{{ t('samba.np_empty') }}</li>
        </ul>
        <div class="flex justify-end gap-2">
          <UButton color="neutral" variant="outline" :label="t('common.cancel')" @click="open = false" />
          <UButton icon="i-lucide-check" :label="t('samba.np_apply')" data-test="nets-pick-apply" @click="apply" />
        </div>
      </div>
    </template>
  </UModal>
</template>
