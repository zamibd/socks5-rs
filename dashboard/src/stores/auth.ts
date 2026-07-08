import { defineStore } from "pinia";
import { api, clearToken, getToken, setToken } from "../api/client";

export const useAuthStore = defineStore("auth", {
  state: () => ({
    token: getToken() as string | null,
    error: "" as string,
    loading: false,
  }),
  getters: {
    isAuthenticated: (state) => !!state.token,
  },
  actions: {
    async login(username: string, password: string): Promise<boolean> {
      this.loading = true;
      this.error = "";
      try {
        const res = await api.login(username, password);
        setToken(res.token);
        this.token = res.token;
        return true;
      } catch (e) {
        this.error = e instanceof Error ? e.message : "login failed";
        return false;
      } finally {
        this.loading = false;
      }
    },
    logout() {
      clearToken();
      this.token = null;
    },
  },
});
