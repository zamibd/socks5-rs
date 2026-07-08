<script setup lang="ts">
import { computed } from "vue";

// A dependency-free SVG sparkline for live traffic graphs.
const props = defineProps<{
  data: number[];
  width?: number;
  height?: number;
  color?: string;
}>();

const w = computed(() => props.width ?? 320);
const h = computed(() => props.height ?? 64);
const stroke = computed(() => props.color ?? "#6366f1");

const path = computed(() => {
  const d = props.data;
  if (d.length < 2) return "";
  const max = Math.max(...d, 1);
  const min = Math.min(...d, 0);
  const range = max - min || 1;
  const stepX = w.value / (d.length - 1);
  return d
    .map((v, i) => {
      const x = i * stepX;
      const y = h.value - ((v - min) / range) * (h.value - 4) - 2;
      return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
});
</script>

<template>
  <svg :width="w" :height="h" :viewBox="`0 0 ${w} ${h}`" class="w-full">
    <path :d="path" :stroke="stroke" fill="none" stroke-width="2" stroke-linejoin="round" />
  </svg>
</template>
