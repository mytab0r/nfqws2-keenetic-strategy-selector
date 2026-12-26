import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { toast } from "@/components/ui/Toast";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Badge, type BadgeKind } from "@/components/ui/Badge";
import { confirmDialog } from "@/components/ui/Confirm";
import type { DoctorCheck, DoctorHealReport, DoctorReport } from "@/types/api";

const SEVERITY_LABEL: Record<DoctorCheck["severity"], string> = {
  info: "Информация",
  warn: "Предупреждение",
  blocking: "Критично",
};
const SEVERITY_KIND: Record<DoctorCheck["severity"], BadgeKind> = {
  info: "ok",
  warn: "warn",
  blocking: "bad",
};

function severityRank(s: DoctorCheck["severity"]) {
  return s === "blocking" ? 2 : s === "warn" ? 1 : 0;
}

export function DoctorList({
  checks,
  onHeal,
  busy,
  confirmingId,
}: {
  checks: DoctorCheck[];
  onHeal: (id: string) => void;
  busy: boolean;
  confirmingId: string | null;
}) {
  const findings = [...checks].sort(
    (a, b) => severityRank(b.severity) - severityRank(a.severity) || Number(b.auto) - Number(a.auto),
  );
  return (
    <div className="space-y-2">
      {findings.map((check) => (
        <div key={check.id} className="flex flex-wrap items-center justify-between gap-2 border border-line rounded-md p-3 text-xs">
          <div className="min-w-0 flex-1">
            <div className="font-medium">{check.title}</div>
            <div className="text-muted">{check.finding.summary}</div>
          </div>
          <Badge kind={SEVERITY_KIND[check.severity]}>{SEVERITY_LABEL[check.severity]}</Badge>
          {check.finding.found && check.auto ? (
            <Button
              variant="default"
              disabled={busy || confirmingId === check.id}
              onClick={() => void onHeal(check.id)}
            >
              {confirmingId === check.id ? "Исправляю…" : "Исправить"}
            </Button>
          ) : check.finding.found ? (
            <Button variant="ghost" disabled size="mini" title="Ручное лечение — без кнопки «Исправить»">
              Ручное лечение
            </Button>
          ) : null}
        </div>
      ))}
    </div>
  );
}

export function DoctorStatus() {
  const [report, setReport] = useState<DoctorReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const mounted = useRef(false);

  const load = useCallback(async () => {
    try {
      setError("");
      setReport(await api<DoctorReport>("GET", "/api/system/doctor"));
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void load();
    mounted.current = true;
    return () => { mounted.current = false; };
  }, [load]);

  const heal = async (id: string) => {
    const check = (report?.checks ?? []).find((c) => c.id === id);
    if (!check || !check.auto || !check.finding.found) return;
    const ok = await confirmDialog({
      title: `Исправить «${check.title}»?`,
      body: `Применить лечение проверки "${check.title}"?`,
      confirmLabel: "Исправить",
      cancelLabel: "Отмена",
    });
    if (!ok) return;
    setConfirmingId(id);
    setBusy(true);
    setError("");
    try {
      await api<DoctorHealReport>("POST", "/api/system/doctor/apply", {
        checks: [check.id],
        confirm: true,
      });
      toast(`Исправлено: ${check.title}`, "ok");
      if (mounted.current) void load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setConfirmingId(null);
      setBusy(false);
    }
  };

  const findings = (report?.checks.filter((c) => c.finding.found) ?? []).length;

  const header = (
    <>
      <span className="font-medium">Состояние</span>
      <span className="ml-2 text-xs text-muted">({findings} находок)</span>
    </>
  );

  if (!report) return <Card title="Состояние" sub="Проверки панели"><span className="text-xs text-muted">Загрузка…</span></Card>;
  if (error)
    return (
      <Card title="Состояние" sub="Проверки панели">
        <p role="alert" className="text-xs text-bad">{error}</p>
        <Button mini onClick={() => { void load(); }}>Повторить</Button>
      </Card>
    );
  const foundChecks = report.checks.filter((c) => c.finding.found);
  if (foundChecks.length === 0)
    return (
      <Card title="Состояние" sub="Проверки панели">
        <p className="text-xs text-muted">Нарушений не найдено.</p>
      </Card>
    );

  return (
    <Card title={header as unknown as string} sub="Проверки панели · находки doctor">
      <DoctorList
        checks={report.checks}
        onHeal={heal}
        busy={busy}
        confirmingId={confirmingId}
      />
    </Card>
  );
}
