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
    <DoctorList checks={[check("awg.receipt.stray_active", { severity: "blocking" })]} />,
  );
  assert.match(html, /awg\.receipt\.stray_active/);
  assert.match(html, /Критично/);
  assert.match(html, /нарушение найдено/);
});

test("DoctorList renders no heal buttons", () => {
  const html = renderToStaticMarkup(
    <DoctorList
      checks={[
        check("awg.receipt.stray_active", { auto: true }),
        check("awg.receipt.dangling_target", { auto: false }),
        check("awg.engine.native_available", { auto: false, finding: { found: false, summary: "" } }),
      ]}
    />,
  );
  assert.equal((html.match(/<button/g) ?? []).length, 0, "no manual heal buttons remain");
  assert.equal(html.includes("Ручное лечение"), false);
  assert.match(html, /лечение применяется автоматически/);
});

test("DoctorList sorts blocking findings first and auto findings before manual ones", () => {
  const html = renderToStaticMarkup(
    <DoctorList
      checks={[
        check("a.warn-auto", { severity: "warn", auto: true }),
        check("b.blocking-manual", { severity: "blocking", auto: false }),
        check("c.info-auto", { severity: "info", auto: true }),
      ]}
    />,
  );
  const first = html.indexOf("b.blocking-manual");
  const second = html.indexOf("a.warn-auto");
  const third = html.indexOf("c.info-auto");
  assert.ok(first < second && second < third, "blocking before warn before info");
});
