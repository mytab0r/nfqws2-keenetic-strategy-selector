import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { MihomoContent } from "./Index";

const noop = () => {};
const base = (overrides: Record<string, unknown> = {}) => ({ status: null, loading: true, error: null, busy: false, importBusy: false, exportBusy: false, onRetry: noop, onImport: noop, onExport: noop, ...overrides });

test("MihomoContent renders loading state", () => {
  const html = renderToStaticMarkup(<MihomoContent {...base()} />);
  assert.match(html, /Загрузка статуса/);
});

test("MihomoContent renders error state with retry button", () => {
  const html = renderToStaticMarkup(<MihomoContent {...base({ loading: false, error: "boom" })} />);
  assert.match(html, /boom/);
  assert.match(html, /Повторить/);
});

test("MihomoContent disables retry button while busy", () => {
  const html = renderToStaticMarkup(<MihomoContent {...base({ loading: false, error: "boom", busy: true })} />);
  assert.match(html, /Повторяю…/);
  assert.match(html, /disabled/);
});

test("MihomoContent renders not-running state", () => {
  const html = renderToStaticMarkup(<MihomoContent {...base({ loading: false, error: null, status: { running: false } })} />);
  assert.match(html, /not installed or not running/);
});

test("MihomoContent lists nodes, groups and rules when running", () => {
  const html = renderToStaticMarkup(
    <MihomoContent {...base({ loading: false, error: null, status: { running: true, version: "1.19.0", proxies: ["node-a"], groups: ["group-a"], rules: ["MATCH,DIRECT"] } })} />,
  );
  assert.match(html, /v1\.19\.0/);
  assert.match(html, /node-a/);
  assert.match(html, /group-a/);
  assert.match(html, /MATCH,DIRECT/);
});

test("MihomoContent shows empty states", () => {
  const html = renderToStaticMarkup(<MihomoContent {...base({ loading: false, error: null, status: { running: true, version: "1.19.0" } })} />);
  assert.match(html, /No nodes/);
  assert.match(html, /No groups/);
  assert.match(html, /No rules/);
});

test("MihomoContent shows import and export actions when running", () => {
  const html = renderToStaticMarkup(<MihomoContent {...base({ loading: false, error: null, status: { running: true, version: "1.19.0" } })} />);
  assert.match(html, /Импорт/);
  assert.match(html, /Экспорт YAML/);
});
