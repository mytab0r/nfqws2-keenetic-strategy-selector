import { useCallback, useState } from "react";
import { api } from "@/lib/api";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Badge, type BadgeKind } from "@/components/ui/Badge";
import { usePoll } from "@/lib/hooks";
import type { DoctorCheck, DoctorReport } from "@/types/api";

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

export function DoctorList({ checks }: { checks: DoctorCheck[] }) {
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
          {check.finding.found ? (
            <span className="text-xs text-muted" aria-live="polite">лечение применяется автоматически</span>
          ) : null}
        </div>
      ))}
    </div>
  );
}

export function DoctorStatus() {
  const [report, setReport] = useState<DoctorReport | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try {
      setReport(await api<DoctorReport>("GET", "/api/system/doctor"));
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);

  // usePoll делает первый тик сразу и повторяет по таймеру, пока компонент смонтирован.
  usePoll(load, 12_000);

  if (error)
    return (
      <Card title="Состояние" sub="Проверки панели">
        <p role="alert" className="text-xs text-bad">{error}</p>
        <Button mini onClick={() => { void load(); }}>Повторить</Button>
      </Card>
    );
  if (!report) return <Card title="Состояние" sub="Проверки панели"><span className="text-xs text-muted">Загрузка…</span></Card>;
  const foundChecks = report.checks.filter((c) => c.finding.found);
  if (foundChecks.length === 0)
    return (
      <Card title="Состояние" sub="Проверки панели">
        <p className="text-xs text-muted">Нарушений не найдено.</p>
      </Card>
    );

  return (
    <Card title="Состояние" sub="Проверки панели · находки doctor">
      <p className="text-xs text-muted" aria-live="polite">Нарушения исправляются автоматически — действие с вашей стороны не требуется.</p>
      <DoctorList checks={report.checks} />
    </Card>
  );
}
