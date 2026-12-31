import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiHTTPError } from "@/lib/api";
import { Badge, type BadgeKind } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Spinner } from "@/components/ui/Spinner";
import { Switch } from "@/components/ui/Switch";
import { toast } from "@/components/ui/Toast";
import { confirmDialog } from "@/components/ui/Confirm";

export type ModuleState = "absent" | "ready" | "disabled" | "update_available" | "unknown" | "error";

export interface ModuleStatus {
  id: string;
  title: string;
  kind: "binary" | "package";
  installed: boolean;
  version: string;
  available_version: string;
  source: string;
  enabled: boolean;
  state: ModuleState;
  error: string;
}

export type ModuleAction = "install" | "update" | "enabled";
export interface ModuleBusy {
  id: string;
  action: ModuleAction;
}

interface ActionResponse {
  ok: boolean;
  module?: ModuleStatus;
  error?: string;
}

interface EnabledResponse {
  ok?: boolean;
  module?: ModuleStatus;
}

const STATE_LABEL: Record<ModuleState, string> = {
  absent: "не установлен",
  ready: "готов",
  disabled: "отключён",
  update_available: "есть обновление",
  unknown: "версия неизвестна",
  error: "ошибка",
};

const STATE_KIND: Record<ModuleState, BadgeKind> = {
  absent: "warn",
  ready: "ok",
  disabled: "neutral",
  update_available: "warn",
  unknown: "warn",
  error: "bad",
};

/** Бинарный модуль = внешний демон; отключение включённого и рабочего просит подтверждение. */
export function isActiveDaemon(m: ModuleStatus): boolean {
  return m.kind === "binary" && m.enabled &&
    (m.state === "ready" || m.state === "update_available" || m.state === "unknown");
}

/** 409 от модульного API (установка уже запущена / обновление недоступно) — понятный текст. */
export function actionErrorMessage(error: unknown, fallback: string): string {
  if (error instanceof ApiHTTPError && error.status === 409) {
    return `${error.message}. Дождитесь завершения операции и повторите позже.`;
  }
  return (error as Error)?.message || fallback;
}

const MODULE_GROUPS: { kind: ModuleStatus["kind"]; title: string }[] = [
  { kind: "binary", title: "Бинари" },
  { kind: "package", title: "Пакеты" },
];

const SOURCE_LABEL: Record<string, string> = {
  feed: "фид",
  release: "релиз",
  build: "сборка",
  manual: "вручную",
};

interface ModuleCardProps {
  module: ModuleStatus;
  busy: ModuleAction | null;
  onInstall: (id: string) => void;
  onUpdate: (id: string) => void;
  onToggle: (id: string, enabled: boolean) => void;
}

export function ModuleCard({ module: m, busy, onInstall, onUpdate, onToggle }: ModuleCardProps) {
  const disabled = busy !== null;
  const version = m.version || "—";
  const available = m.available_version && m.available_version !== m.version ? ` · доступна ${m.available_version}` : "";
  const source = m.source ? SOURCE_LABEL[m.source] ?? m.source : "";
  const action = m.state === "update_available"
    ? { kind: "update" as const, label: busy === "update" ? "Обновление…" : "Обновить", run: onUpdate }
    : !m.installed
      ? { kind: "install" as const, label: busy === "install" ? "Установка…" : "Установить", run: onInstall }
      : null;

  return (
    <div className="flex flex-wrap items-start justify-between gap-3 border-t border-line-soft py-3.5 first:border-t-0">
      <div className="min-w-0 flex-1 basis-56 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[13.5px] font-medium">{m.title}</span>
          <Badge kind={STATE_KIND[m.state]}>{STATE_LABEL[m.state]}</Badge>
        </div>
        <div className="text-xs text-muted [overflow-wrap:anywhere]">
          Версия: {version}{available}
          {source && ` · источник: ${source}`}
        </div>
        {m.error && <p role="alert" className="text-xs text-bad [overflow-wrap:anywhere]">{m.error}</p>}
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-3">
        <Switch
          checked={m.enabled}
          onChange={(on) => { if (!disabled) onToggle(m.id, on); }}
          label="Включён"
          aria-label={`${m.title}: включён`}
          disabled={disabled}
        />
        {action && (
          <Button variant="primary" disabled={disabled} onClick={() => action.run(m.id)}>
            {action.label}
          </Button>
        )}
      </div>
    </div>
  );
}

interface ModulesContentProps {
  modules: ModuleStatus[] | null;
  error: string;
  busy: ModuleBusy | null;
  onRetry: () => void;
  onInstall: (id: string) => void;
  onUpdate: (id: string) => void;
  onToggle: (id: string, enabled: boolean) => void;
}

export function ModulesContent({ modules, error, busy, onRetry, onInstall, onUpdate, onToggle }: ModulesContentProps) {
  if (modules === null) {
    return (
      <Card title="Модули" sub="установка и включение модулей панели">
        {error ? (
          <>
            <p role="alert" className="text-xs text-bad [overflow-wrap:anywhere]">{error}</p>
            <Button mini className="mt-3" onClick={onRetry}>Повторить</Button>
          </>
        ) : (
          <div className="flex items-center gap-2 text-xs text-muted" role="status">
            <Spinner className="h-4 w-4 border-2" />
            Загрузка модулей…
          </div>
        )}
      </Card>
    );
  }

  return (
    <Card title="Модули" sub="установка и включение модулей панели">
      {error && <p role="alert" className="mb-2 text-xs text-bad [overflow-wrap:anywhere]">{error}</p>}
      {modules.length === 0 ? (
        <p className="text-xs text-muted">Модули не найдены.</p>
      ) : (
        MODULE_GROUPS.map(({ kind, title }) => {
          const items = modules.filter((m) => m.kind === kind);
          if (items.length === 0) return null;
          return (
            <section key={kind} aria-label={title} className="mb-2 last:mb-0">
              <h3 className="pb-1 pt-2 text-xs font-medium uppercase tracking-wide text-muted">{title}</h3>
              {items.map((m) => (
                <ModuleCard
                  key={m.id}
                  module={m}
                  busy={busy?.id === m.id ? busy.action : null}
                  onInstall={onInstall}
                  onUpdate={onUpdate}
                  onToggle={onToggle}
                />
              ))}
            </section>
          );
        })
      )}
    </Card>
  );
}

export function Modules() {
  const [modules, setModules] = useState<ModuleStatus[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<ModuleBusy | null>(null);
  const busyRef = useRef(false);

  const load = useCallback(async () => {
    setError("");
    setModules(null);
    try {
      const data = await api<{ modules: ModuleStatus[] }>("GET", "/api/modules");
      setModules(data.modules ?? []);
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const replace = useCallback((updated: ModuleStatus) => {
    setModules((prev) => prev?.map((m) => (m.id === updated.id ? updated : m)) ?? prev);
  }, []);

  const run = async (id: string, action: ModuleAction, title: string, fn: () => Promise<void>) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy({ id, action });
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(actionErrorMessage(e, `Ошибка модуля «${title}»`));
    } finally {
      busyRef.current = false;
      setBusy(null);
    }
  };

  const titleOf = (id: string) => modules?.find((m) => m.id === id)?.title ?? id;

  const install = (id: string) => {
    const title = titleOf(id);
    void run(id, "install", title, async () => {
      const r = await api<ActionResponse>("POST", `/api/modules/${id}/install`, {});
      if (r.module) replace(r.module);
      if (!r.ok) throw new Error(r.error || "Ошибка установки");
      toast(`Модуль «${title}» установлен`, "ok");
    });
  };

  const update = (id: string) => {
    const title = titleOf(id);
    void run(id, "update", title, async () => {
      const r = await api<ActionResponse>("POST", `/api/modules/${id}/update`, {});
      if (r.module) replace(r.module);
      if (!r.ok) throw new Error(r.error || "Ошибка обновления");
      toast(`Модуль «${title}» обновлён`, "ok");
    });
  };

  const toggle = (id: string, enabled: boolean) => {
    const title = titleOf(id);
    const target = modules?.find((m) => m.id === id);
    if (!enabled && target && isActiveDaemon(target)) {
      void confirmDialog({
        title: `Отключить модуль «${title}»?`,
        body: "Активный демон будет остановлен, связанные соединения прервутся.",
        confirmLabel: "Отключить",
        danger: true,
      }).then((ok) => { if (ok) doToggle(id, title, false); });
      return;
    }
    doToggle(id, title, enabled);
  };

  const doToggle = (id: string, title: string, enabled: boolean) => {
    void run(id, "enabled", title, async () => {
      const r = await api<EnabledResponse>("POST", `/api/modules/${id}/enabled`, { enabled });
      if (r.module) replace(r.module);
      toast(enabled ? `Модуль «${title}» включён` : `Модуль «${title}» отключён`, "ok");
    });
  };

  return (
    <ModulesContent
      modules={modules}
      error={error}
      busy={busy}
      onRetry={() => void load()}
      onInstall={install}
      onUpdate={update}
      onToggle={toggle}
    />
  );
}
