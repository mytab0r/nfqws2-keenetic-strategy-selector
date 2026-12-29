import React, { useRef, useState } from "react";
import { api, downloadFile } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Spinner } from "@/components/ui/Spinner";
import { Modal } from "@/components/ui/Modal";
import { Field } from "@/components/ui/form";
import { toast } from "@/components/ui/Toast";

export interface MihomoStatus {
  running?: boolean;
  version?: string;
  controller?: string;
  error?: string;
  proxies?: string[];
  groups?: string[];
  rules?: string[];
}

interface ProxyPreview {
  name: string;
  type: string;
}

interface ContentProps {
  status: MihomoStatus | null;
  loading: boolean;
  error: string | null;
  busy: boolean;
  importBusy: boolean;
  exportBusy: boolean;
  onRetry: () => void;
  onImport: () => void;
  onExport: () => void;
}

export function MihomoContent({
  status,
  loading,
  error,
  busy,
  importBusy,
  exportBusy,
  onRetry,
  onImport,
  onExport,
}: ContentProps) {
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

      <div className="mt-4 flex items-center gap-3 flex-wrap">
        <Button variant="default" disabled={importBusy} onClick={onImport}>
          {importBusy ? "Импорт…" : "Импорт"}
        </Button>
        <Button variant="default" disabled={exportBusy} onClick={onExport}>
          {exportBusy ? "Экспорт…" : "Экспорт YAML"}
        </Button>
        <Button variant="default" disabled>
          Restart
        </Button>
        <span className="ml-2 text-xs text-muted-foreground">(not implemented)</span>
      </div>
    </>
  );
}

interface MihomoImportExportFormProps {
  filename: string;
  preview: ProxyPreview[] | null;
  busy: boolean;
  error: string;
  onChooseFile: (file: File) => void;
  onRefresh: () => void;
  onApply: () => void;
}

export function MihomoImportExportForm({
  filename, preview, busy, error, onChooseFile, onRefresh, onApply,
}: MihomoImportExportFormProps) {
  return (
    <>
      <p className="mb-3 text-xs text-muted">
        Загрузите файл конфига Mihomo/Clash (YAML/JSON) или ZIP-архив с несколькими файлами. Секреты не показываются.
      </p>
      <Field label="Файл конфига">
        <input
          type="file"
          accept=".yaml,.yml,.json,.zip"
          disabled={busy}
          onChange={(e) => { const f = e.target.files?.[0]; if (f) void onChooseFile(f); e.target.value = ""; }}
          className="block w-full rounded-lg border border-line bg-input p-2 text-xs"
        />
      </Field>
      {filename && <p className="mt-2 text-xs text-muted">{filename}</p>}
      {busy && <p role="status" className="mt-3 text-xs text-muted">Проверка конфига…</p>}
      {error && <p role="alert" className="mt-3 text-xs text-bad">{error}</p>}
      {preview && preview.length > 0 && <>
        <div className="mt-4 grid gap-2 rounded-lg border border-line p-3 text-xs sm:grid-cols-3">
          <div className="font-semibold">Узлов</div>
          <div>{preview.length}</div>
          <div className="text-muted">после слияния и дедуп</div>
          {preview.map((p, i) => (
            <React.Fragment key={i}>
              <div className="text-muted">{p.name}</div>
              <div className="text-muted">{p.type}</div>
              <div className="text-muted text-right">—</div>
            </React.Fragment>
          ))}
        </div>
        <p className="mt-3 text-xs text-warn">Имена дубликатов получают суффикс « #N». Секреты не импортируются.</p>
      </>}
      <div className="mt-4 flex flex-wrap justify-end gap-2.5">
        <Button disabled={busy} onClick={onRefresh}>
          {filename ? "Обновить просмотр" : "Выбрать файл"}
        </Button>
        <Button variant="primary" disabled={!preview || busy} onClick={onApply}>
          {busy ? "Применяю…" : "Применить импорт"}
        </Button>
      </div>
    </>
  );
}

interface MihomoImportExportModalProps {
  open: boolean;
  onClose: () => void;
  filename: string;
  preview: ProxyPreview[] | null;
  busy: boolean;
  error: string;
  onChooseFile: (file: File) => void;
  onRefresh: () => void;
  onApply: () => void;
}

export function MihomoImportExportModal({
  open, onClose, filename, preview, busy, error, onChooseFile, onRefresh, onApply,
}: MihomoImportExportModalProps) {
  return (
    <>
      <Button variant="default" disabled={busy} onClick={() => onClose()}>
        {busy ? "Импорт…" : "Импорт конфига"}
      </Button>
      {open && (
        <Modal
          title="Импорт конфига Mihomo"
          onClose={onClose}
          children={<></>}
          actions={ <> <Button disabled={busy} onClick={onClose}>Отмена</Button>
            <MihomoImportExportForm
              filename={filename} preview={preview} busy={busy} error={error}
              onChooseFile={onChooseFile} onRefresh={onRefresh} onApply={onApply}
            /> </>}
        >
        </Modal>
      )}
    </>
  );
}

export function MihomoImportExport() {
  const [open, setOpen] = useState(false);
  const [document, setDocument] = useState("");
  const [filename, setFilename] = useState("");
  const [preview, setPreview] = useState<ProxyPreview[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const mounted = useRef(true);

  const choose = async (file?: File) => {
    if (!file) return;
    setDocument(""); setFilename(file.name); setPreview(null); setError("");
    try {
      const text = await file.text();
      setDocument(text);
      const result = await importRaw(text);
      if (!mounted.current) return;
      setPreview(result.proxies ?? []);
    } catch (e) {
      if (mounted.current) setError((e as Error).message);
    }
  };

  const importRaw = async (text: string) => {
    const res = await fetch("/api/mihomo/import", {
      method: "POST",
      headers: { "Content-Type": "application/x-yaml" },
      body: text,
    });
    if (res.status === 401) throw new Error("Требуется вход");
    const txt = await res.text();
    let data: { ok?: boolean; proxies?: ProxyPreview[]; error?: string };
    try { data = JSON.parse(txt || "{}"); } catch { data = {}; }
    if (!res.ok) throw new Error(data.error || res.statusText);
    return data as { ok: boolean; proxies: ProxyPreview[] };
  };

  const apply = async () => {
    if (!document || busy) return;
    setBusy(true); setError("");
    try {
      const state = {
        proxies: preview?.map((p) => ({ name: p.name, type: p.type })) ?? [],
        "proxy-groups": [],
        rules: ["MATCH,DIRECT"],
        dns: {},
        tun: { enable: false },
      };
      await api<{ ok: boolean }>("POST", "/api/mihomo/apply", state);
      if (!mounted.current) return;
      setOpen(false);
      toast("Конфиг импортирован", "ok");
    } catch (e) {
      if (mounted.current) setError((e as Error).message);
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const reset = () => { setDocument(""); setFilename(""); setPreview(null); setError(""); setOpen(true); };

  return (
    <MihomoImportExportModal
      open={open}
      onClose={() => { setOpen(false); reset(); }}
      filename={filename}
      preview={preview}
      busy={busy}
      error={error}
      onChooseFile={choose}
      onRefresh={() => { void choose(new File([document], filename || "config.yaml")); }}
      onApply={apply}
    />
  );
}

export default function MihomoIndex() {
  const [status, setStatus] = useState<MihomoStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [importBusy, setImportBusy] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);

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

  const handleImport = () => setImportBusy(true);

  const handleExport = async () => {
    setExportBusy(true);
    try {
      const yaml = await api<string>("GET", "/api/mihomo/export", undefined, { responseType: "text" });
      downloadFile(URL.createObjectURL(new Blob([yaml], { type: "application/x-yaml" })), "mihomo.yaml");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setExportBusy(false);
    }
  };

  return (
    <>
      <MihomoContent
        status={status}
        loading={loading}
        error={error}
        busy={busy}
        importBusy={importBusy}
        exportBusy={exportBusy}
        onRetry={retry}
        onImport={handleImport}
        onExport={handleExport}
      />
      <MihomoImportExport />
    </>
  );
}
