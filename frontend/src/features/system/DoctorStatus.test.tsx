import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { DoctorList } from "./DoctorStatus";
import type { DoctorCheck } from "@/types/api";

const check = (id: string, patch: Partial<DoctorCheck> = {}): DoctorCheck => ({
  id,
  title: id,
  severity: "warn" as const,
  auto: true,
  finding: { found: true, summary: "нарушение найдено", details: null },
  ...patch,
});

test("DoctorList renders each finding with severity badge and summary", () => {
  const html = renderToStaticMarkup(
    <DoctorList checks={[check("awg.receipt.stray_active", { severity: "blocking" })]}
      onHeal={() => {}}
      busy={false}
      confirmingId={null}
    />,
  );
  assert.match(html, /awg\.receipt\.stray_active/);
  assert.match(html, /Критично/);
  assert.match(html, /нарушение найдено/);
});

test("DoctorList shows an 'Исправить' button only for auto checks with a found issue", () => {
  const html = renderToStaticMarkup(
    <DoctorList
      checks={[
        check("awg.receipt.stray_active", { auto: true }),
        check("awg.receipt.dangling_target", { auto: false }),
        check("awg.engine.native_available", { auto: false, finding: { found: false, summary: "" } }),
      ]}
      onHeal={() => {}}
      busy={false}
      confirmingId={null}
    />,
  );
  assert.match(html, /Исправить/);
  // count real action buttons: a <button whose accessible text is exactly "Исправить"
  assert.equal((html.match(/<button[^>]*>Исправить<\/button>/g) ?? []).length, 1, "only the auto check with a found issue gets the 'Исправить' button");
  assert.match(html, /Ручное лечение/);
  // clean check (not found) renders nothing actionable
  assert.equal(html.includes("native_available"), true);
});

test("DoctorList disables the button while busy or confirming the same check", () => {
  const busy = renderToStaticMarkup(
    <DoctorList checks={[check("x")]} onHeal={() => {}} busy={true} confirmingId={null} />,
  );
  assert.match(busy, /disabled/);
  const confirming = renderToStaticMarkup(
    <DoctorList checks={[check("x")]} onHeal={() => {}} busy={false} confirmingId="x" />,
  );
  assert.match(confirming, /disabled/);
  const idle = renderToStaticMarkup(
    <DoctorList checks={[check("x")]} onHeal={() => {}} busy={false} confirmingId={null} />,
  );
  assert.equal(idle.includes('disabled=""'), false);
});

test("DoctorList sorts blocking findings first and auto findings before manual ones", () => {
  const html = renderToStaticMarkup(
    <DoctorList
      checks={[
        check("a.warn-auto", { severity: "warn", auto: true }),
        check("b.blocking-manual", { severity: "blocking", auto: false }),
        check("c.info-auto", { severity: "info", auto: true }),
      ]}
      onHeal={() => {}}
      busy={false}
      confirmingId={null}
    />,
  );
  const first = html.indexOf("b.blocking-manual");
  const second = html.indexOf("a.warn-auto");
  const third = html.indexOf("c.info-auto");
  assert.ok(first < second && second < third, "blocking before warn before info");
});
