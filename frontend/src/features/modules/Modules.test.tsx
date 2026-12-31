import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { ModuleCard, ModulesContent, type ModuleStatus } from "./Modules";

const noop = () => {};
const moduleOf = (overrides: Partial<ModuleStatus> = {}): ModuleStatus => ({
  id: "mihomo",
  title: "Mihomo",
  kind: "binary",
  installed: false,
  version: "",
  available_version: "",
  source: "feed",
  enabled: true,
  state: "absent",
  error: "",
  ...overrides,
});

const contentProps = (overrides: Record<string, unknown> = {}) => ({
  modules: null,
  error: "",
  busy: null,
  onRetry: noop,
  onInstall: noop,
  onUpdate: noop,
  onToggle: noop,
  ...overrides,
});

test("ModulesContent renders loading state", () => {
  const html = renderToStaticMarkup(<ModulesContent {...contentProps()} />);
  assert.match(html, /Загрузка модулей/);
});

test("ModulesContent renders error state with retry button", () => {
  const html = renderToStaticMarkup(<ModulesContent {...contentProps({ error: "boom" })} />);
  assert.match(html, /role="alert"/);
  assert.match(html, /boom/);
  assert.match(html, /Повторить/);
});

test("ModulesContent renders empty state", () => {
  const html = renderToStaticMarkup(<ModulesContent {...contentProps({ modules: [] })} />);
  assert.match(html, /Модули не найдены/);
});

test("ModuleCard absent shows install button and status", () => {
  const html = renderToStaticMarkup(
    <ModuleCard module={moduleOf()} busy={null} onInstall={noop} onUpdate={noop} onToggle={noop} />,
  );
  assert.match(html, /Mihomo/);
  assert.match(html, /не установлен/);
  assert.match(html, /Установить/);
  assert.doesNotMatch(html, /Обновить/);
});

test("ModuleCard update_available shows versions and update button", () => {
  const html = renderToStaticMarkup(
    <ModuleCard
      module={moduleOf({ installed: true, state: "update_available", version: "1.19.36", available_version: "1.20.0" })}
      busy={null}
      onInstall={noop}
      onUpdate={noop}
      onToggle={noop}
    />,
  );
  assert.match(html, /1\.19\.36/);
  assert.match(html, /1\.20\.0/);
  assert.match(html, /есть обновление/);
  assert.match(html, /Обновить/);
  assert.doesNotMatch(html, /Установить/);
});

test("ModuleCard ready shows version, source and enabled switch", () => {
  const html = renderToStaticMarkup(
    <ModuleCard
      module={moduleOf({ installed: true, state: "ready", version: "1.19.36" })}
      busy={null}
      onInstall={noop}
      onUpdate={noop}
      onToggle={noop}
    />,
  );
  assert.match(html, /готов/);
  assert.match(html, /1\.19\.36/);
  assert.match(html, /фид/);
  assert.match(html, /Включён/);
  assert.match(html, /aria-label="Mihomo: включён"/);
  assert.doesNotMatch(html, /Установить/);
  assert.doesNotMatch(html, /Обновить/);
});

test("ModuleCard disables controls and shows busy label during install", () => {
  const html = renderToStaticMarkup(
    <ModuleCard module={moduleOf()} busy="install" onInstall={noop} onUpdate={noop} onToggle={noop} />,
  );
  assert.match(html, /Установка…/);
  assert.match(html, /disabled/);
});

test("ModuleCard disables controls and shows busy label during update", () => {
  const html = renderToStaticMarkup(
    <ModuleCard
      module={moduleOf({ installed: true, state: "update_available", version: "1.19.36", available_version: "1.20.0" })}
      busy="update"
      onInstall={noop}
      onUpdate={noop}
      onToggle={noop}
    />,
  );
  assert.match(html, /Обновление…/);
  assert.match(html, /disabled/);
});

test("ModuleCard shows module error", () => {
  const html = renderToStaticMarkup(
    <ModuleCard
      module={moduleOf({ installed: true, state: "error", error: "битый бинарь & <script>" })}
      busy={null}
      onInstall={noop}
      onUpdate={noop}
      onToggle={noop}
    />,
  );
  assert.match(html, /role="alert"/);
  assert.match(html, /битый бинарь &amp; &lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
});

test("ModulesContent renders list and action error", () => {
  const html = renderToStaticMarkup(
    <ModulesContent {...contentProps({ modules: [moduleOf({ installed: true, state: "ready", version: "1.19.36" })], error: "установка уже запущена" })} />,
  );
  assert.match(html, /Mihomo/);
  assert.match(html, /role="alert"/);
  assert.match(html, /установка уже запущена/);
});
