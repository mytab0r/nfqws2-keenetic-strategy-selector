import { api } from "@/lib/api";
import type { ProxyConnection, ProxyStatus, ProxySubscription } from "@/types/api";

/** Клиент к /api/proxy (контракт design §7). Секреты (URI, пароли, ключи) не
 *  логируются и не возвращаются в открытом виде — API маскирует их. */
export interface AddConnectionInput { uri: string; name?: string }
export interface UpdateConnectionInput { name?: string; enabled?: boolean }
export interface ImportResult { added: number; skipped: number; errors: string[] }

export async function fetchProxyStatus(): Promise<ProxyStatus> {
  return api<ProxyStatus>("GET", "/api/proxy/status");
}

export async function fetchConnections(): Promise<{ connections: ProxyConnection[]; active_id: string | null }> {
  return api<{ connections: ProxyConnection[]; active_id: string | null }>("GET", "/api/proxy/connections");
}

export async function addConnection(input: AddConnectionInput): Promise<ProxyConnection> {
  return api<ProxyConnection>("POST", "/api/proxy/connections", input);
}

export async function updateConnection(id: string, input: UpdateConnectionInput): Promise<void> {
  await api("PUT", `/api/proxy/connections/${encodeURIComponent(id)}`, input);
}

export async function deleteConnection(id: string): Promise<void> {
  await api("DELETE", `/api/proxy/connections/${encodeURIComponent(id)}`);
}

export async function setActiveConnection(id: string | null): Promise<void> {
  await api("POST", "/api/proxy/active", { id });
}

export async function importProxyText(text: string): Promise<ImportResult> {
  return api<ImportResult>("POST", "/api/proxy/import", { text });
}

export async function fetchSubscriptions(): Promise<{ subscriptions: ProxySubscription[] }> {
  return api<{ subscriptions: ProxySubscription[] }>("GET", "/api/proxy/subscriptions");
}

export async function addSubscription(url: string, name?: string): Promise<void> {
  await api("POST", "/api/proxy/subscriptions", { url, name });
}

export async function deleteSubscription(id: string): Promise<void> {
  await api("DELETE", `/api/proxy/subscriptions/${encodeURIComponent(id)}`);
}

export async function refreshSubscription(id: string): Promise<void> {
  await api("POST", `/api/proxy/subscriptions/${encodeURIComponent(id)}/refresh`);
}

export async function applyProxy(): Promise<void> {
  await api("POST", "/api/proxy/apply");
}

/** Клиентское сообщение об ошибке без раскрытия секретов. */
export function proxyErrorMessage(error: unknown): string {
  return (error as Error)?.message || "Ошибка";
}
