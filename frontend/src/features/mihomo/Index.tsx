import { useState } from "react";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Spinner } from "@/components/ui/Spinner";

export interface MihomoStatus {
  running?: boolean;
  version?: string;
  controller?: string;
  error?: string;
  proxies?: string[];
  groups?: string[];
  rules?: string[];
}

interface ContentProps {
  status: MihomoStatus | null;
  loading: boolean;
  error: string | null;
  busy: boolean;
  onRetry: () => void;
}

export function MihomoContent({ status, loading, error, busy, onRetry }: ContentProps) {
  if (loading && !status) {
    return (
      <Card title="Mihomo" sub="Загрузка статуса">
        <div className="flex items-center gap-2 text-xs text-muted-foreground" role="status">
          <Spinner className="h-4 w-4 border-2" />
          Загрузка статуса mihomo…
        </div>
      </Card>
    );
  }

  if (error) {
    return (
      <Card title="Mihomo" sub="Ошибка">
        <p className="text-xs text-warn" role="status">
          {error}
        </p>
        <Button variant="default" className="mt-3" disabled={busy} onClick={onRetry}>
          {busy ? "Повторяю…" : "Повторить"}
        </Button>
      </Card>
    );
  }

  if (!status?.running) {
    return (
      <Card title="Mihomo" sub="Proxy & DNS routing via Mihomo engine">
        <p className="text-xs text-warn" role="status">
          {status?.error || "Mihomo not installed or not running. Install mihomo to use this tab."}
        </p>
      </Card>
    );
  }

  const sections = [
    { title: "Nodes", items: status.proxies ?? [], empty: "No nodes" },
    { title: "Groups", items: status.groups ?? [], empty: "No groups" },
    { title: "Rules", items: status.rules ?? [], empty: "No rules" },
  ];

  return (
    <>
      <Card title="Mihomo" sub="Proxy & DNS routing via Mihomo engine">
        <p className="text-xs text-muted-foreground" role="status">
          {`Mihomo running${status.version ? ` v${status.version}` : ""}`}
        </p>
        {status.error && (
          <p className="mt-2 text-xs text-warn" role="status">
            {status.error}
          </p>
        )}
      </Card>

      {sections.map(({ title, items, empty }) => (
        <Card key={title} title={title} sub={items.length > 0 ? undefined : `no ${title.toLowerCase()} configured`}>
          <ul className="space-y-1 text-sm">
            {items.map((item, i) => (
              <li key={i} className="break-all text-muted-foreground">
                {item}
              </li>
            ))}
            {items.length === 0 && <li className="text-xs italic text-muted-foreground">{empty}</li>}
          </ul>
        </Card>
      ))}

      <div className="mt-4">
        <Button variant="default" disabled>
          Restart
        </Button>
        <span className="ml-2 text-xs text-muted-foreground">(not implemented)</span>
      </div>
    </>
  );
}

export default function MihomoIndex() {
  const [status, setStatus] = useState<MihomoStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = async (signal?: AbortSignal) => {
    try {
      const data = await api<MihomoStatus>("GET", "/api/mihomo/status", undefined, { signal });
      if (signal?.aborted) return;
      setStatus(data);
      setError(null);
    } catch (e) {
      if (!signal?.aborted) setError((e as Error).message);
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  };

  usePoll(refresh, 10000);

  const retry = async () => {
    setBusy(true);
    setLoading(true);
    setError(null);
    try { await refresh(); } finally { setBusy(false); }
  };

  return <MihomoContent status={status} loading={loading} error={error} busy={busy} onRetry={retry} />;
}
