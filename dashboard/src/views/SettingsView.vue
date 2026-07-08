<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api, type ServerInfo } from "../api/client";

const info = ref<ServerInfo | null>(null);
const message = ref("");
const error = ref("");

// Backup / restore state.
const backupBusy = ref(false);
const restoreBusy = ref(false);
const backupMsg = ref("");
const backupErr = ref("");
const fileInput = ref<HTMLInputElement | null>(null);

async function reload() {
  message.value = "";
  error.value = "";
  try {
    await api.reload();
    message.value = "Configuration reloaded successfully.";
  } catch (e) {
    error.value = e instanceof Error ? e.message : "reload failed";
  }
}

async function downloadBackup() {
  backupMsg.value = "";
  backupErr.value = "";
  backupBusy.value = true;
  try {
    const { blob, filename } = await api.downloadBackup();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    backupMsg.value = `Backup downloaded (${filename}).`;
  } catch (e) {
    backupErr.value = e instanceof Error ? e.message : "backup failed";
  } finally {
    backupBusy.value = false;
  }
}

function pickRestoreFile() {
  backupMsg.value = "";
  backupErr.value = "";
  fileInput.value?.click();
}

async function onRestoreFile(event: Event) {
  const target = event.target as HTMLInputElement;
  const file = target.files?.[0];
  target.value = ""; // allow re-selecting the same file later
  if (!file) return;

  if (
    !window.confirm(
      `Restore from "${file.name}"?\n\nExisting tenants and users with matching IDs will be OVERWRITTEN. New ones will be added. Nothing is deleted.`,
    )
  ) {
    return;
  }

  restoreBusy.value = true;
  backupMsg.value = "";
  backupErr.value = "";
  try {
    const text = await file.text();
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch {
      throw new Error("selected file is not valid JSON");
    }
    const result = await api.restore(doc);
    backupMsg.value = `Restore complete: ${result.tenants_restored} tenant(s), ${result.users_restored} user(s).`;
  } catch (e) {
    backupErr.value = e instanceof Error ? e.message : "restore failed";
  } finally {
    restoreBusy.value = false;
  }
}

onMounted(async () => {
  try {
    info.value = await api.serverInfo();
  } catch {
    /* ignore */
  }
});
</script>

<template>
  <div class="mx-auto w-full max-w-2xl space-y-6">
    <h2 class="text-xl font-semibold sm:text-2xl">Settings</h2>

    <div class="card space-y-3">
      <h3 class="font-medium">Server status</h3>
      <dl v-if="info" class="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2 sm:gap-2">
        <dt class="text-slate-400">Version</dt>
        <dd>{{ info.version }}</dd>
        <dt class="text-slate-400">Listening</dt>
        <dd class="break-all font-mono">{{ info.listen }}</dd>
        <dt class="text-slate-400">Workers</dt>
        <dd>{{ info.workers || "auto (per CPU)" }}</dd>
        <dt class="text-slate-400">TLS</dt>
        <dd>{{ info.tls_enabled ? "enabled" : "disabled" }}</dd>
        <dt class="text-slate-400">UDP</dt>
        <dd>{{ info.udp_enabled ? "enabled" : "disabled" }}</dd>
      </dl>
    </div>

    <div class="card space-y-3">
      <h3 class="font-medium">Configuration</h3>
      <p class="text-sm text-slate-400">
        Reload the configuration from disk without dropping active connections.
      </p>
      <button class="btn-primary w-full sm:w-auto" @click="reload">Reload config</button>
      <p v-if="message" class="text-sm text-emerald-400">{{ message }}</p>
      <p v-if="error" class="text-sm text-red-400">{{ error }}</p>
    </div>

    <div class="card space-y-3">
      <h3 class="font-medium">Backup &amp; restore</h3>
      <p class="text-sm text-slate-400">
        Download a JSON backup of all tenants and users, or restore from a backup file.
        Restore merges by ID (existing entries are overwritten, new ones added; nothing is
        deleted).
      </p>
      <div class="flex flex-col gap-2 sm:flex-row">
        <button
          class="btn-primary w-full sm:w-auto"
          :disabled="backupBusy"
          @click="downloadBackup"
        >
          {{ backupBusy ? "Preparing…" : "Download backup" }}
        </button>
        <button
          class="btn-ghost w-full sm:w-auto"
          :disabled="restoreBusy"
          @click="pickRestoreFile"
        >
          {{ restoreBusy ? "Restoring…" : "Restore from file…" }}
        </button>
        <input
          ref="fileInput"
          type="file"
          accept="application/json,.json"
          class="hidden"
          @change="onRestoreFile"
        />
      </div>
      <p class="text-xs text-amber-400">
        The backup contains password hashes. Store it securely and delete copies when no
        longer needed.
      </p>
      <p v-if="backupMsg" class="text-sm text-emerald-400">{{ backupMsg }}</p>
      <p v-if="backupErr" class="text-sm text-red-400">{{ backupErr }}</p>
    </div>
  </div>
</template>
