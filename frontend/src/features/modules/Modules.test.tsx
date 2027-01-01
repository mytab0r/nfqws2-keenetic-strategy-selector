import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { ApiHTTPError } from "@/lib/api";
import { ModuleCard, ModulesContent, actionErrorMessage, isActiveDaemon, type ModuleStatus } from "./Modules";

const noop = () => {};
const moduleOf = (overrides: Partial<ModuleStatus> = {}): ModuleStatus => ({
  id: "awgtun-cli",
  title: "awgtun-cli",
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
  assert.match(html, /awgtun-cli/);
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
  assert.match(html, /aria-label="awgtun-cli: включён"/);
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
  assert.match(html, /awgtun-cli/);
  assert.match(html, /role="alert"/);
  assert.match(html, /установка уже запущена/);
});

test("ModulesContent groups binaries and packages with headings", () => {
  const html = renderToStaticMarkup(
    <ModulesContent
      {...contentProps({
        modules: [
          moduleOf({ id: "trace", title: "Трассировка (trace)", kind: "package", state: "ready", installed: true }),
          moduleOf(),
        ],
      })}
    />,
  );
  assert.match(html, /Бинари/);
  assert.match(html, /Пакеты/);
  assert.ok(html.indexOf("Бинари") < html.indexOf("Пакеты"), "binary group first");
  assert.ok(html.indexOf("awgtun-cli") < html.indexOf("Трассировка (trace)"), "awgtun-cli in binary group");
});

test("isActiveDaemon detects enabled installed binary modules only", () => {
  assert.equal(isActiveDaemon(moduleOf({ installed: true, enabled: true, state: "ready" })), true);
  assert.equal(isActiveDaemon(moduleOf({ installed: true, enabled: true, state: "update_available" })), true);
  assert.equal(isActiveDaemon(moduleOf({ installed: true, enabled: false, state: "disabled" })), false);
  assert.equal(isActiveDaemon(moduleOf({ installed: false, enabled: true, state: "absent" })), false);
  assert.equal(isActiveDaemon(moduleOf({ kind: "package", installed: true, enabled: true, state: "ready" })), false);
});

test("actionErrorMessage explains 409 install conflict from ApiHTTPError", () => {
  const conflict = new ApiHTTPError("установка уже запущена", 409);
  const msg = actionErrorMessage(conflict, "запасной текст");
  assert.match(msg, /установка уже запущена/);
  assert.match(msg, /Повторить|позже/);
  assert.equal(actionErrorMessage(new Error("фид недоступен"), "запасной текст"), "фид недоступен");
  assert.equal(actionErrorMessage(new Error(""), "запасной текст"), "запасной текст");
});
