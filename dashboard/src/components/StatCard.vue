<script setup lang="ts">
defineProps<{
  label: string;
  value: string | number;
  hint?: string;
}>();
</script>

<template>
  <div class="card">
    <p class="text-sm text-slate-400">{{ label }}</p>
    <p class="mt-2 text-2xl font-semibold tracking-tight sm:text-3xl">{{ value }}</p>
    <p v-if="hint" class="mt-1 text-xs text-slate-500">{{ hint }}</p>
  </div>
</template>
