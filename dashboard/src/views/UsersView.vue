<script setup lang="ts">
import { onMounted, reactive, ref } from "vue";
import { api, type User } from "../api/client";

const users = ref<User[]>([]);
const error = ref("");
const showCreate = ref(false);

const form = reactive({
  username: "",
  password: "",
  concurrent_limit: 0,
  bandwidth_limit: 0,
  speed_limit: 0,
});

function fmtBytes(n: number): string {
  if (n === 0) return "unlimited";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${units[i]}`;
}

async function load() {
  try {
    users.value = await api.listUsers();
    error.value = "";
  } catch (e) {
    error.value = e instanceof Error ? e.message : "failed to load users";
  }
}

async function create() {
  try {
    await api.createUser({ ...form });
    showCreate.value = false;
    Object.assign(form, { username: "", password: "", concurrent_limit: 0, bandwidth_limit: 0, speed_limit: 0 });
    await load();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "failed to create user";
  }
}

async function toggleStatus(u: User) {
  const status = u.status === "active" ? "suspended" : "active";
  await api.updateUser(u.uuid, { status });
  await load();
}

async function resetUsage(u: User) {
  await api.resetBandwidth(u.uuid);
  await load();
}

async function remove(u: User) {
  if (!confirm(`Delete user ${u.username}?`)) return;
  await api.deleteUser(u.uuid);
  await load();
}

onMounted(load);
</script>

<template>
  <div class="space-y-6">
    <header class="page-header">
      <h2 class="text-xl font-semibold sm:text-2xl">Users</h2>
      <button class="btn-primary w-full sm:w-auto" @click="showCreate = !showCreate">
        {{ showCreate ? "Cancel" : "New user" }}
      </button>
    </header>

    <p v-if="error" class="text-sm text-red-400">{{ error }}</p>

    <form
      v-if="showCreate"
      class="card grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3"
      @submit.prevent="create"
    >
      <div>
        <label class="mb-1 block text-sm text-slate-400">Username</label>
        <input v-model="form.username" class="input" required />
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">Password</label>
        <input v-model="form.password" type="password" class="input" required />
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">Concurrent limit</label>
        <input v-model.number="form.concurrent_limit" type="number" class="input" />
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">Bandwidth limit (bytes)</label>
        <input v-model.number="form.bandwidth_limit" type="number" class="input" />
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">Speed limit (B/s)</label>
        <input v-model.number="form.speed_limit" type="number" class="input" />
      </div>
      <div class="flex items-end sm:col-span-2 lg:col-span-1">
        <button class="btn-primary w-full">Create</button>
      </div>
    </form>

    <!-- Mobile cards -->
    <div class="space-y-3 md:hidden">
      <article v-for="u in users" :key="u.uuid" class="card space-y-3">
        <div class="flex items-start justify-between gap-3">
          <div class="min-w-0">
            <p class="truncate font-medium">{{ u.username }}</p>
            <span
              class="badge mt-1"
              :class="u.status === 'active' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'"
            >
              {{ u.status }}
            </span>
          </div>
        </div>
        <dl class="grid grid-cols-2 gap-3">
          <div>
            <dt class="data-label">Usage</dt>
            <dd class="data-value">{{ fmtBytes(u.upload_usage + u.download_usage) }}</dd>
          </div>
          <div>
            <dt class="data-label">Quota</dt>
            <dd class="data-value">{{ fmtBytes(u.bandwidth_limit) }}</dd>
          </div>
          <div>
            <dt class="data-label">Concurrent</dt>
            <dd class="data-value">{{ u.concurrent_limit === 0 ? "∞" : u.concurrent_limit }}</dd>
          </div>
        </dl>
        <div class="flex flex-col gap-2 sm:flex-row">
          <button class="btn-ghost flex-1" @click="toggleStatus(u)">
            {{ u.status === "active" ? "Suspend" : "Activate" }}
          </button>
          <button class="btn-ghost flex-1" @click="resetUsage(u)">Reset</button>
          <button class="btn-danger flex-1" @click="remove(u)">Delete</button>
        </div>
      </article>
      <p v-if="users.length === 0" class="card text-center text-slate-500">No users yet.</p>
    </div>

    <!-- Desktop table -->
    <div class="card hidden overflow-x-auto p-0 md:block">
      <table class="w-full min-w-[640px] text-left text-sm">
        <thead class="border-b border-slate-800 text-slate-400">
          <tr>
            <th class="px-4 py-3">Username</th>
            <th class="px-4 py-3">Status</th>
            <th class="px-4 py-3">Usage</th>
            <th class="px-4 py-3">Quota</th>
            <th class="px-4 py-3">Concurrent</th>
            <th class="px-4 py-3 text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="u in users" :key="u.uuid" class="border-b border-slate-800/60">
            <td class="px-4 py-3 font-medium">{{ u.username }}</td>
            <td class="px-4 py-3">
              <span
                class="badge"
                :class="u.status === 'active' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'"
              >
                {{ u.status }}
              </span>
            </td>
            <td class="px-4 py-3 text-slate-300">
              {{ fmtBytes(u.upload_usage + u.download_usage) }}
            </td>
            <td class="px-4 py-3 text-slate-300">{{ fmtBytes(u.bandwidth_limit) }}</td>
            <td class="px-4 py-3 text-slate-300">
              {{ u.concurrent_limit === 0 ? "∞" : u.concurrent_limit }}
            </td>
            <td class="px-4 py-3">
              <div class="flex justify-end gap-2">
                <button class="btn-ghost" @click="toggleStatus(u)">
                  {{ u.status === "active" ? "Suspend" : "Activate" }}
                </button>
                <button class="btn-ghost" @click="resetUsage(u)">Reset</button>
                <button class="btn-danger" @click="remove(u)">Delete</button>
              </div>
            </td>
          </tr>
          <tr v-if="users.length === 0">
            <td colspan="6" class="px-4 py-8 text-center text-slate-500">No users yet.</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
