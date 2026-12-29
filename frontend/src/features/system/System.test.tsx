import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { BugReport, UpdateChannelPicker } from "./System";

test("BugReport card renders without crashing", () => {
  const html = renderToStaticMarkup(<BugReport />);
  assert.ok(html.length > 0);
  assert.match(html, /Отчёты об ошибках/);
});

test("UpdateChannelPicker renders both descriptions and checks selected channel", () => {
  const html = renderToStaticMarkup(<UpdateChannelPicker value="stable" onChange={() => {}} busy={false} />);
  assert.ok(html.length > 0);
  assert.match(html, /Стабильная версия/);
  assert.match(html, /Dev-версия/);
  // выбранный канал — checked
  assert.match(html, /<input type="radio".*value="stable".*checked/);
  assert.match(html, /<input type="radio".*value="dev".*checked=?\s*(?!checked)/);
  const htmlDev = renderToStaticMarkup(<UpdateChannelPicker value="dev" onChange={() => {}} busy={false} />);
  assert.match(htmlDev, /<input type="radio".*value="dev".*checked/);
});
