import { useCallback, useEffect, useRef, useState } from "react";
import { cn } from "@/lib/cn";
import { PageHeader, StatsStrip } from "@/components/ui/FeaturePage";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Field, Input } from "@/components/ui/form";
import { Skeleton } from "@/components/ui/Skeleton";
import { Switch } from "@/components/ui/Switch";
import { toast } from "@/components/ui/Toast";
import { confirmDialog } from "@/components/ui/Confirm";
import { tableCls, tdCls, thBase, EmptyRow } from "@/components/ui/Table";
import { Badge } from "@/components/ui/Badge";
import { usePoll } from "@/lib/hooks";
import * as proxy from "./proxyApi";
import type { ProxyConnection, ProxyStatus, ProxySubscription } from "@/types/api";

const CONN_STATUS_KIND: Record<string, "ok" | "bad" | "neutral"> = {
  active: "ok", connecting: "neutral", error: "bad", disabled: "neutral", stopped: "neutral",
};

export default function Proxy() {
  const [status, setStatus] = useState<ProxyStatus | null>(null);
  const [connections, setConnections] = useState<ProxyConnection[]>([]);
  const [subscriptions, setSubscriptions] = useState<ProxySubscription[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [err, setError] = useState("");
  const busyRef = useRef(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [newUri, setNewUri] = useState("");
  const [newName, setNewName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [subName, setSubName] = useState("");

  const load = useCallback(async () => {
    if (busyRef.current) return;
    try {
      const [st, conns, subs] = await Promise.all([
        proxy.fetchProxyStatus(),
        proxy.fetchConnections(),
        proxy.fetchSubscriptions(),
      ]);
      setStatus(st);
      setConnections(conns.connections ?? []);
      setSubscriptions(subs.subscriptions ?? []);
      setLoaded(true);
      setError("");
    } catch (cause) {
      setError(proxy.proxyErrorMessage(cause));
    }
  }, []);

  useEffect(() => { void load(); }, [load]);
  usePoll(load, 5000);

  const perform = async (key: string, operation: () => Promise<void>) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(key);
    setError("");
    try { await operation(); await load(); }
    catch (cause) { const message = proxy.proxyErrorMessage(cause); setError(message); toast(message, "err"); }
    finally { busyRef.current = false; setBusy(null); }
  };

  const addUri = async () => {
    if (!newUri.trim()) return;
    await perform("add", async () => {
      await proxy.addConnection({ uri: newUri.trim(), name: newName.trim() || undefined });
      setNewUri(""); setNewName("");
    });
  };

  const toggleConnection = async (c: ProxyConnection) => {
    if (busyRef.current) return;
    const target = !c.enabled;
    const title = target ? `Включить «${c.name || c.id}»?` : `Выключить «${c.name || c.id}»?`;
    if (target || c.active) {
      if (!(await confirmDialog({ title, body: target ? "Подключение станет активным и будет использоваться маршрутизацией." : "Активное подключение будет остановлено, трафик через него прервётся.", confirmLabel: target ? "Включить" : "Выключить", danger: !target }))) return;
    }
    await perform(`toggle:${c.id}`, async () => {
      await proxy.updateConnection(c.id, { enabled: target });
      if (target) await proxy.setActiveConnection(c.id);
      else if (c.active) await proxy.setActiveConnection(null);
    });
  };

  const deleteConnection = async (c: ProxyConnection) => {
    if (!(await confirmDialog({ title: `Удалить подключение «${c.name || c.id}»?`, body: "Подключение будет удалено из конфига и остановлено, если оно активно.", confirmLabel: "Удалить", danger: true }))) return;
    await perform(`delete:${c.id}`, async () => {
      await proxy.deleteConnection(c.id);
      toast("Подключение удалено", "ok");
    });
  };

  const importList = async () => {
    if (!newUri.trim()) return;
    await perform("import", async () => {
      const r = await proxy.importProxyText(newUri.trim());
      setNewUri("");
      if (r.errors.length) toast(`Импорт: добавлено ${r.added}, пропущено ${r.skipped}, ошибок ${r.errors.length}`, "warn");
      else toast(`Импорт: добавлено ${r.added}`, "ok");
    });
  };

  const addSubscription = async () => {
    if (!subUrl.trim()) return;
    await perform("sub-add", async () => {
      await proxy.addSubscription(subUrl.trim(), subName.trim() || undefined);
      setSubUrl(""); setSubName("");
    });
  };

  const refreshSub = async (s: ProxySubscription) => {
    await perform(`sub-refresh:${s.id}`, async () => { await proxy.refreshSubscription(s.id); });
  };

  const deleteSub = async (s: ProxySubscription) => {
    if (!(await confirmDialog({ title: `Удалить подписку «${s.name || s.id}»?`, confirmLabel: "Удалить", danger: true }))) return;
    await perform(`sub-delete:${s.id}`, async () => { await proxy.deleteSubscription(s.id); toast("Подписка удалена", "ok"); });
  };

  const disabled = busyRef.current;
  const activeId = status?.active_id ?? null;

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <PageHeader title="Прокси-подключения" description="SOCKS5/HTTP- и TPROXY-подключения, URI-подписки и выбор активного соединения."
        actions={<Button mini onClick={() => void load()} disabled={disabled} aria-busy={disabled}>↻ Обновить</Button>} />
      <Card title="Статус прокси" sub="механизм, входящие порты и активное соединение" className="sm:min-w-0">
        <StatsStrip label="Прокси" items={[
          { label: "Статус", value: loaded ? (status?.running ? "Работает" : status?.enabled ? "Включён" : "Выключен") : "—", hint: status?.running ? `PID ${status.pid ?? "—"}` : err ? `Ошибка: ${err}` : "Загрузка…", tone: loaded ? (status?.running ? "ok" : status?.enabled ? "neutral" : "bad") : "neutral" },
          { label: "Активное", value: loaded ? (activeId ? connections.find((c) => c.id === activeId)?.name || activeId : "—") : "—", hint: activeId ? "используется маршрутизацией" : "не выбрано" },
          { label: "Подключений", value: loaded ? String(status?.connections_count ?? connections.length) : "—", hint: "все / включены" },
          { label: "SOCKS5", value: loaded ? status?.listen.socks5 : "—", hint: "inbound" },
          { label: "HTTP", value: loaded ? status?.listen.http : "—", hint: "inbound" },
        ]} />
        {status?.last_error && <p role="alert" className="mt-3 text-xs text-bad [overflow-wrap:anywhere]">Последняя ошибка прокси: {status.last_error}</p>}
      </Card>

      <Card title="Подключения" sub="добавьте URI (vless://, trojan://, ss://, hysteria2://), выберите активное" className="sm:min-w-0">
        <div className="mb-3 grid min-w-0 gap-3 sm:grid-cols-[240px_minmax(0,1fr)_auto]">
          <Field label="URI подключения"><Input aria-label="URI подключения" value={newUri} placeholder="vless://uuid@server:port" onChange={event => setNewUri(event.target.value)} onKeyDown={event => { if (event.key === "Enter") { event.preventDefault(); void addUri(); } }} disabled={disabled} /></Field>
          <Field label="Название (опц.)"><Input aria-label="Название подключения" value={newName} placeholder="Мой прокси" onChange={event => setNewName(event.target.value)} disabled={disabled} /></Field>
          <Button variant="primary" disabled={disabled || !newUri.trim()} onClick={addUri}>{busy === "add" ? "Добавление…" : "Добавить URI"}</Button>
          <Button variant="ghost" disabled={disabled || !newUri.trim()} onClick={importList}>{busy === "import" ? "Импорт…" : "Импортировать список"}</Button>
        </div>
        {err && <p role="alert" className="mb-3 rounded-lg border border-line bg-bad-bg p-3 text-xs text-bad [overflow-wrap:anywhere]">{err}</p>}
        <div className="min-w-0">
          <table className={cn(tableCls, "min-w-[720px]")}>
            <thead>
              <tr>
                <th className={thBase}>Подключение</th>
                <th className={thBase}>Протокол</th>
                <th className={thBase}>Сервер:порт</th>
                <th className={thBase}>Статус</th>
                <th className={thBase}>Активный</th>
                <th className={thBase}>Вкл.</th>
                <th className={thBase}>Действия</th>
              </tr>
            </thead>
            <tbody>
              {!loaded && !err && Array.from({ length: 5 }).map((_, i) => (
                <tr key={`sk${i}`}>{["", "", "", "", "", ""].map((_, j) => <td key={j} className={tdCls}><Skeleton className="h-4" /></td>)}</tr>
              ))}
              {!loaded && err && <EmptyRow colSpan={7}>Данные временно недоступны.</EmptyRow>}
              {loaded && connections.length === 0 && <EmptyRow colSpan={7}>Нет подключений. Добавьте URI выше или импортируйте подписку.</EmptyRow>}
              {loaded && connections.map((c) => (
                <tr key={c.id} className="hover:bg-line-soft">
                  <td className={cn(tdCls, "min-w-[190px] max-w-[320px] [overflow-wrap:anywhere]")}>
                    <span className={cn("block text-ink", c.enabled ? "font-medium" : "text-muted")}>{c.name || c.id}</span>
                    {c.protocol !== "unknown" && <span className="mt-0.5 block font-mono text-[10px] text-muted">{c.protocol}</span>}
                  </td>
                  <td className={cn(tdCls, "font-mono text-xs [overflow-wrap:anywhere]")}>{c.server}:{c.port}</td>
                  <td className={tdCls}><Badge kind={CONN_STATUS_KIND[c.status] ?? "neutral"}>{c.status}</Badge>{c.last_error && <div className="mt-0.5 font-mono text-[11px] text-muted" title={c.last_error}>{c.last_error}</div>}</td>
                  <td className={cn(tdCls, "whitespace-nowrap")}>
                    {c.active ? <span className="rounded bg-ok-bg text-ok px-1.5 py-0.5 text-[11px] font-semibold">да</span> : <span className="text-muted">—</span>}
                  </td>
                  <td className={cn(tdCls, "whitespace-nowrap")}>
                    <Switch checked={c.enabled} onChange={() => void toggleConnection(c)} label="включён" aria-label={`${c.name || c.id}: включён`} disabled={disabled} />
                  </td>
                  <td className={cn(tdCls, "whitespace-nowrap")}>
                    {(!c.active || c.enabled) && <Button mini variant="danger" disabled={disabled} onClick={() => void deleteConnection(c)} aria-label={`Удалить подключение ${c.name || c.id}`}>Удалить</Button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card title="Подписки" sub="импорт списка URI по URL, обновление по расписанию" className="sm:min-w-0">
        <div className="mb-3 grid min-w-0 gap-3 sm:grid-cols-[240px_minmax(0,1fr)_auto]">
          <Field label="URL подписки"><Input aria-label="URL подписки" value={subUrl} placeholder="https://example.com/sub" onChange={event => setSubUrl(event.target.value)} disabled={disabled} /></Field>
          <Field label="Название (опц.)"><Input aria-label="Название подписки" value={subName} placeholder="Моя подписка" onChange={event => setSubName(event.target.value)} disabled={disabled} /></Field>
          <Button variant="primary" disabled={disabled || !subUrl.trim()} onClick={addSubscription}>{busy === "sub-add" ? "Добавление…" : "Добавить подписку"}</Button>
        </div>
        <div className="min-w-0">
          <table className={cn(tableCls, "min-w-[640px]")}>
            <thead>
              <tr>
                <th className={thBase}>Подписка</th>
                <th className={thBase}>URL (маска)</th>
                <th className={thBase}>Обновлено</th>
                <th className={thBase}>URI</th>
                <th className={thBase}>Ошибка</th>
                <th className={thBase}>Действия</th>
              </tr>
            </thead>
            <tbody>
              {!loaded && !err && Array.from({ length: 3 }).map((_, i) => (
                <tr key={`ssk${i}`}>{["", "", "", "", ""].map((_, j) => <td key={j} className={tdCls}><Skeleton className="h-4" /></td>)}</tr>
              ))}
              {!loaded && err && <EmptyRow colSpan={6}>Данные временно недоступны.</EmptyRow>}
              {loaded && subscriptions.length === 0 && <EmptyRow colSpan={6}>Нет подписок. Добавьте URL выше.</EmptyRow>}
              {loaded && subscriptions.map((s) => (
                <tr key={s.id} className="hover:bg-line-soft">
                  <td className={cn(tdCls, "min-w-[160px] max-w-[260px] [overflow-wrap:anywhere]")}>{s.name || s.id}</td>
                  <td className={cn(tdCls, "font-mono text-xs [overflow-wrap:anywhere]")}>{s.url_masked}</td>
                  <td className={cn(tdCls, "whitespace-nowrap tabular-nums")}>{s.updated_at ? new Date(s.updated_at).toLocaleString("ru-RU") : "—"}</td>
                  <td className={cn(tdCls, "tabular-nums")}>{s.count}</td>
                  <td className={cn(tdCls, "min-w-[170px] max-w-[260px] [overflow-wrap:anywhere]")}>{s.error || "—"}</td>
                  <td className={cn(tdCls, "whitespace-nowrap")}>
                    <Button mini disabled={disabled} onClick={() => void refreshSub(s)} aria-label={`Обновить подписку ${s.name || s.id}`}>{busy === `sub-refresh:${s.id}` ? "…" : "Обновить"}</Button>
                    <Button mini variant="danger" disabled={disabled} onClick={() => void deleteSub(s)} aria-label={`Удалить подписку ${s.name || s.id}`}>Удалить</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
