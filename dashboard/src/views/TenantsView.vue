<script setup lang="ts">
import { onMounted, reactive, ref } from "vue";
import { api, type Tenant } from "../api/client";

const tenants = ref<Tenant[]>([]);
const error = ref("");
const showCreate = ref(false);

const form = reactive({
  name: "",
  api_key: "",
  user_limit: 0,
  bandwidth_limit: 0,
});

async function load() {
  try {
    tenants.value = await api.listTenants();
    error.value = "";
  } catch (e) {
    error.value = e instanceof Error ? e.message : "failed to load tenants";
  }
}

async function create() {
  try {
    await api.createTenant({ ...form });
    showCreate.value = false;
    Object.assign(form, { name: "", api_key: "", user_limit: 0, bandwidth_limit: 0 });
    await load();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "failed to create tenant";
  }
}

async function remove(t: Tenant) {
  if (!confirm(`Delete tenant ${t.name}?`)) return;
  await api.deleteTenant(t.id);
  await load();
}

onMounted(load);
</script>

<template>
  <div class="space-y-6">
    <header class="page-header">
      <h2 class="text-xl font-semibold sm:text-2xl">Tenants</h2>
      <button class="btn-primary w-full sm:w-auto" @click="showCreate = !showCreate">
        {{ showCreate ? "Cancel" : "New tenant" }}
      </button>
    </header>

    <p v-if="error" class="text-sm text-red-400">{{ error }}</p>

    <form v-if="showCreate" class="card grid grid-cols-1 gap-4 sm:grid-cols-2" @submit.prevent="create">
      <div>
        <label class="mb-1 block text-sm text-slate-400">Name</label>
        <input v-model="form.name" class="input" required />
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">API key</label>
        <input v-model="form.api_key" class="input" required />
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">User limit</label>
        <input v-model.number="form.user_limit" type="number" class="input" />
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">Bandwidth limit (bytes)</label>
        <input v-model.number="form.bandwidth_limit" type="number" class="input" />
      </div>
      <div class="sm:col-span-2">
        <button class="btn-primary w-full sm:w-auto">Create tenant</button>
      </div>
    </form>

    <!-- Mobile cards -->
    <div class="space-y-3 md:hidden">
      <article v-for="t in tenants" :key="t.id" class="card space-y-3">
        <div class="min-w-0">
          <p class="truncate font-medium">{{ t.name }}</p>
          <p class="mt-1 break-all font-mono text-xs text-slate-400">{{ t.id }}</p>
        </div>
        <dl class="grid grid-cols-2 gap-3">
          <div>
            <dt class="data-label">User limit</dt>
            <dd class="data-value">{{ t.user_limit === 0 ? "∞" : t.user_limit }}</dd>
          </div>
          <div>
            <dt class="data-label">Status</dt>
            <dd class="data-value">{{ t.status }}</dd>
          </div>
        </dl>
        <button class="btn-danger w-full" @click="remove(t)">Delete</button>
      </article>
      <p v-if="tenants.length === 0" class="card text-center text-slate-500">No tenants yet.</p>
    </div>

    <!-- Desktop table -->
    <div class="card hidden overflow-x-auto p-0 md:block">
      <table class="w-full min-w-[560px] text-left text-sm">
        <thead class="border-b border-slate-800 text-slate-400">
          <tr>
            <th class="px-4 py-3">Name</th>
            <th class="px-4 py-3">ID</th>
            <th class="px-4 py-3">User limit</th>
            <th class="px-4 py-3">Status</th>
            <th class="px-4 py-3 text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="t in tenants" :key="t.id" class="border-b border-slate-800/60">
            <td class="px-4 py-3 font-medium">{{ t.name }}</td>
            <td class="px-4 py-3 font-mono text-xs text-slate-400">{{ t.id }}</td>
            <td class="px-4 py-3">{{ t.user_limit === 0 ? "∞" : t.user_limit }}</td>
            <td class="px-4 py-3">{{ t.status }}</td>
            <td class="px-4 py-3 text-right">
              <button class="btn-danger" @click="remove(t)">Delete</button>
            </td>
          </tr>
          <tr v-if="tenants.length === 0">
            <td colspan="5" class="px-4 py-8 text-center text-slate-500">No tenants yet.</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
