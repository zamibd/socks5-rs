<script setup lang="ts">
import { ref, watch } from "vue";
import { RouterLink, RouterView, useRoute, useRouter } from "vue-router";
import { useAuthStore } from "../stores/auth";

const auth = useAuthStore();
const router = useRouter();
const route = useRoute();
const navOpen = ref(false);

const nav = [
  { to: "/", label: "Overview", exact: true },
  { to: "/users", label: "Users" },
  { to: "/tenants", label: "Tenants" },
  { to: "/sessions", label: "Live Sessions" },
  { to: "/settings", label: "Settings" },
];

function logout() {
  navOpen.value = false;
  auth.logout();
  router.push({ name: "login" });
}

function closeNav() {
  navOpen.value = false;
}

watch(
  () => route.path,
  () => {
    navOpen.value = false;
  },
);
</script>

<template>
  <div class="flex h-full flex-col lg:flex-row">
    <!-- Mobile top bar -->
    <header
      class="flex shrink-0 items-center justify-between border-b border-slate-800 bg-slate-900/90 px-4 py-3 lg:hidden"
    >
      <button
        type="button"
        class="btn-ghost -ml-1 px-2"
        aria-label="Open navigation menu"
        @click="navOpen = true"
      >
        <svg class="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path stroke-linecap="round" d="M4 7h16M4 12h16M4 17h16" />
        </svg>
      </button>
      <div class="text-center">
        <p class="text-sm font-semibold">socks5-rs</p>
        <p class="text-xs text-slate-500">Admin Console</p>
      </div>
      <button type="button" class="btn-ghost px-2 text-xs" @click="logout">Sign out</button>
    </header>

    <!-- Mobile drawer backdrop -->
    <button
      v-if="navOpen"
      type="button"
      class="fixed inset-0 z-40 bg-black/60 lg:hidden"
      aria-label="Close navigation menu"
      @click="closeNav"
    />

    <!-- Sidebar -->
    <aside
      class="fixed inset-y-0 left-0 z-50 flex w-72 max-w-[85vw] flex-col border-r border-slate-800 bg-slate-900 p-4 transition-transform duration-200 ease-out lg:static lg:z-auto lg:w-60 lg:max-w-none lg:translate-x-0 lg:bg-slate-900/80"
      :class="navOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'"
    >
      <div class="mb-6 flex items-start justify-between px-2 lg:mb-8">
        <div>
          <h1 class="text-lg font-bold">socks5-rs</h1>
          <p class="text-xs text-slate-500">Admin Console</p>
        </div>
        <button
          type="button"
          class="btn-ghost px-2 lg:hidden"
          aria-label="Close navigation menu"
          @click="closeNav"
        >
          <svg class="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path stroke-linecap="round" d="M6 6l12 12M18 6L6 18" />
          </svg>
        </button>
      </div>

      <nav class="flex-1 space-y-1">
        <RouterLink
          v-for="item in nav"
          :key="item.to"
          :to="item.to"
          class="block rounded-md px-3 py-2.5 text-sm text-slate-300 hover:bg-slate-800"
          active-class="bg-brand-600 text-white hover:bg-brand-700"
          :exact-active-class="item.exact ? 'bg-brand-600 text-white' : ''"
        >
          {{ item.label }}
        </RouterLink>
      </nav>

      <button class="btn-ghost mt-4 hidden lg:inline-flex" @click="logout">Sign out</button>
    </aside>

    <main class="min-h-0 flex-1 overflow-y-auto overflow-x-hidden p-4 sm:p-6 lg:p-8">
      <RouterView />
    </main>
  </div>
</template>
