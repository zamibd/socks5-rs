<script setup lang="ts">
import { ref } from "vue";
import { useRouter } from "vue-router";
import { useAuthStore } from "../stores/auth";

const auth = useAuthStore();
const router = useRouter();
const username = ref("admin");
const password = ref("");

async function submit() {
  if (await auth.login(username.value, password.value)) {
    router.push({ name: "overview" });
  }
}
</script>

<template>
  <div class="flex h-full items-center justify-center px-4 py-6 sm:px-6">
    <form class="card w-full max-w-sm space-y-4 sm:p-6" @submit.prevent="submit">
      <div class="text-center">
        <h1 class="text-2xl font-bold">socks5-rs</h1>
        <p class="text-sm text-slate-400">Sign in to the admin console</p>
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">Username</label>
        <input v-model="username" class="input" autocomplete="username" />
      </div>
      <div>
        <label class="mb-1 block text-sm text-slate-400">Password</label>
        <input v-model="password" type="password" class="input" autocomplete="current-password" />
      </div>
      <p v-if="auth.error" class="text-sm text-red-400">{{ auth.error }}</p>
      <button class="btn-primary w-full" :disabled="auth.loading">
        {{ auth.loading ? "Signing in…" : "Sign in" }}
      </button>
    </form>
  </div>
</template>
