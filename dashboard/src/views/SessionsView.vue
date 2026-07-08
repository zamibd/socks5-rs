<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { api, type Session } from "../api/client";

const sessions = ref<Session[]>([]);
const error = ref("");
let timer: number | undefined;

function fmtBytes(n: number): string {
  const units = ["B", "KiB", "MiB", "GiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${units[i]}`;
}

async function refresh() {
  try {
    sessions.value = await api.sessions();
    error.value = "";
  } catch (e) {
    error.value = e instanceof Error ? e.message : "failed to load sessions";
  }
}

onMounted(() => {
  refresh();
  timer = window.setInterval(refresh, 1500);
});
onUnmounted(() => timer && clearInterval(timer));
</script>

<template>
  <div class="space-y-6">
    <header class="page-header">
      <h2 class="text-xl font-semibold sm:text-2xl">Live Sessions</h2>
      <span class="badge w-fit bg-emerald-500/20 text-emerald-300">{{ sessions.length }} active</span>
    </header>

    <p v-if="error" class="text-sm text-red-400">{{ error }}</p>

    <!-- Mobile cards -->
    <div class="space-y-3 md:hidden">
      <article v-for="s in sessions" :key="s.id" class="card space-y-3">
        <div class="flex items-center justify-between gap-2">
          <span class="badge bg-brand-600/30 uppercase text-brand-50">{{ s.kind }}</span>
          <span class="text-xs text-slate-400">{{ new Date(s.started_at).toLocaleTimeString() }}</span>
        </div>
        <dl class="grid grid-cols-1 gap-3">
          <div>
            <dt class="data-label">User</dt>
            <dd class="data-value">{{ s.username }}</dd>
          </div>
          <div>
            <dt class="data-label">Client</dt>
            <dd class="data-value break-all font-mono text-xs">{{ s.client }}</dd>
          </div>
          <div>
            <dt class="data-label">Target</dt>
            <dd class="data-value break-all font-mono text-xs">{{ s.target }}</dd>
          </div>
          <div class="grid grid-cols-2 gap-3">
            <div>
              <dt class="data-label">Up</dt>
              <dd class="data-value">{{ fmtBytes(s.uploaded) }}</dd>
            </div>
            <div>
              <dt class="data-label">Down</dt>
              <dd class="data-value">{{ fmtBytes(s.downloaded) }}</dd>
            </div>
          </div>
        </dl>
      </article>
      <p v-if="sessions.length === 0" class="card text-center text-slate-500">No active sessions.</p>
    </div>

    <!-- Desktop table -->
    <div class="card hidden overflow-x-auto p-0 md:block">
      <table class="w-full min-w-[720px] text-left text-sm">
        <thead class="border-b border-slate-800 text-slate-400">
          <tr>
            <th class="px-4 py-3">Type</th>
            <th class="px-4 py-3">User</th>
            <th class="px-4 py-3">Client</th>
            <th class="px-4 py-3">Target</th>
            <th class="px-4 py-3">Up</th>
            <th class="px-4 py-3">Down</th>
            <th class="px-4 py-3">Started</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in sessions" :key="s.id" class="border-b border-slate-800/60">
            <td class="px-4 py-3">
              <span class="badge bg-brand-600/30 uppercase text-brand-50">{{ s.kind }}</span>
            </td>
            <td class="px-4 py-3">{{ s.username }}</td>
            <td class="px-4 py-3 font-mono text-xs text-slate-400">{{ s.client }}</td>
            <td class="px-4 py-3 font-mono text-xs text-slate-300">{{ s.target }}</td>
            <td class="px-4 py-3">{{ fmtBytes(s.uploaded) }}</td>
            <td class="px-4 py-3">{{ fmtBytes(s.downloaded) }}</td>
            <td class="px-4 py-3 text-slate-400">{{ new Date(s.started_at).toLocaleTimeString() }}</td>
          </tr>
          <tr v-if="sessions.length === 0">
            <td colspan="7" class="px-4 py-8 text-center text-slate-500">No active sessions.</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
