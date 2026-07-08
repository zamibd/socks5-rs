<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { api, type ServerInfo, type Stats } from "../api/client";
import StatCard from "../components/StatCard.vue";
import Sparkline from "../components/Sparkline.vue";

const info = ref<ServerInfo | null>(null);
const stats = ref<Stats | null>(null);
const error = ref("");

// Rolling traffic history (bytes/sec) for the sparklines.
const uploadHistory = ref<number[]>([]);
const downloadHistory = ref<number[]>([]);
let lastUp = 0;
let lastDown = 0;
let timer: number | undefined;

function fmtBytes(n: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}

async function refresh() {
  try {
    const s = await api.stats();
    if (lastUp || lastDown) {
      uploadHistory.value = [...uploadHistory.value, Math.max(0, s.bytes_uploaded - lastUp)].slice(-40);
      downloadHistory.value = [
        ...downloadHistory.value,
        Math.max(0, s.bytes_downloaded - lastDown),
      ].slice(-40);
    }
    lastUp = s.bytes_uploaded;
    lastDown = s.bytes_downloaded;
    stats.value = s;
    error.value = "";
  } catch (e) {
    error.value = e instanceof Error ? e.message : "failed to load stats";
  }
}

onMounted(async () => {
  try {
    info.value = await api.serverInfo();
  } catch {
    /* ignore */
  }
  await refresh();
  timer = window.setInterval(refresh, 2000);
});
onUnmounted(() => timer && clearInterval(timer));
</script>

<template>
  <div class="space-y-6">
    <header class="page-header">
      <div class="min-w-0">
        <h2 class="text-xl font-semibold sm:text-2xl">Overview</h2>
        <p v-if="info" class="mt-1 break-words text-sm text-slate-400">
          {{ info.name }} v{{ info.version }} · {{ info.listen }} ·
          {{ info.workers || "auto" }} workers ·
          <span :class="info.tls_enabled ? 'text-emerald-400' : 'text-slate-500'">
            TLS {{ info.tls_enabled ? "on" : "off" }}
          </span>
        </p>
      </div>
      <span class="badge w-fit bg-emerald-500/20 text-emerald-300">Live</span>
    </header>

    <p v-if="error" class="text-sm text-red-400">{{ error }}</p>

    <section v-if="stats" class="grid grid-cols-1 gap-3 sm:grid-cols-2 sm:gap-4 lg:grid-cols-4">
      <StatCard label="Active connections" :value="stats.active_connections" />
      <StatCard label="TCP sessions" :value="stats.tcp_sessions" />
      <StatCard label="UDP sessions" :value="stats.udp_sessions" />
      <StatCard label="Total connections" :value="stats.total_connections" />
      <StatCard label="Uploaded" :value="fmtBytes(stats.bytes_uploaded)" />
      <StatCard label="Downloaded" :value="fmtBytes(stats.bytes_downloaded)" />
      <StatCard
        label="Auth failures"
        :value="stats.auth_failures"
        :hint="`${stats.auth_successes} successful`"
      />
      <StatCard
        label="Denied"
        :value="stats.acl_denied + stats.rate_limited"
        :hint="`${stats.rate_limited} rate-limited`"
      />
    </section>

    <section class="grid grid-cols-1 gap-4 md:grid-cols-2">
      <div class="card">
        <p class="mb-2 text-sm text-slate-400">Upload throughput</p>
        <Sparkline :data="uploadHistory" color="#6366f1" />
      </div>
      <div class="card">
        <p class="mb-2 text-sm text-slate-400">Download throughput</p>
        <Sparkline :data="downloadHistory" color="#22d3ee" />
      </div>
    </section>
  </div>
</template>
