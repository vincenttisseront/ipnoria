<script setup lang="ts">
// Bascule FR / EN : la langue active est en gras, l'autre est celle où l'on passe (avant : « EN » seul, pris pour la langue courante).
const { t, lang, setLang } = useT()
</script>

<template>
  <UButton color="neutral" variant="ghost" size="sm" icon="i-lucide-languages" :aria-label="t('nav.language')" :title="t('nav.language')" @click="setLang(lang === 'fr' ? 'en' : 'fr')">
    <span class="font-mono text-xs"><span :class="lang === 'fr' ? 'font-bold' : 'text-muted'">FR</span> / <span :class="lang === 'en' ? 'font-bold' : 'text-muted'">EN</span></span>
  </UButton>
</template>
