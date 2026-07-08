import { createRouter, createWebHistory } from "vue-router";
import { getToken } from "../api/client";

import DashboardLayout from "../layouts/DashboardLayout.vue";
import LoginView from "../views/LoginView.vue";
import OverviewView from "../views/OverviewView.vue";
import UsersView from "../views/UsersView.vue";
import TenantsView from "../views/TenantsView.vue";
import SessionsView from "../views/SessionsView.vue";
import SettingsView from "../views/SettingsView.vue";

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/login", name: "login", component: LoginView },
    {
      path: "/",
      component: DashboardLayout,
      meta: { requiresAuth: true },
      children: [
        { path: "", name: "overview", component: OverviewView },
        { path: "users", name: "users", component: UsersView },
        { path: "tenants", name: "tenants", component: TenantsView },
        { path: "sessions", name: "sessions", component: SessionsView },
        { path: "settings", name: "settings", component: SettingsView },
      ],
    },
    { path: "/:pathMatch(.*)*", redirect: "/" },
  ],
});

router.beforeEach((to) => {
  if (to.meta.requiresAuth && !getToken()) {
    return { name: "login" };
  }
  if (to.name === "login" && getToken()) {
    return { name: "overview" };
  }
  return true;
});
