import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { BugReport, UpdateChannelPicker } from "./System";

test("BugReport card renders without crashing", () => {
  const html = renderToStaticMarkup(<BugReport />);
  assert.ok(html.length > 0);
  assert.match(html, /Отчёты об ошибках/);
});

const radioTag = (html: string, value: "stable" | "dev") => {
  const tag = html.match(new RegExp(`<input[^>]*value="${value}"[^>]*>`))?.[0];
  assert.ok(tag, `нет radio для ${value}`);
  return tag;
};

test("UpdateChannelPicker renders both descriptions and checks selected channel", () => {
  const html = renderToStaticMarkup(<UpdateChannelPicker value="stable" onChange={() => {}} busy={false} />);
  assert.ok(html.length > 0);
  assert.match(html, /Стабильная версия/);
  assert.match(html, /Dev-версия/);
  assert.match(radioTag(html, "stable"), /\schecked=""/);
  assert.doesNotMatch(radioTag(html, "dev"), /\schecked=""/);
  const htmlDev = renderToStaticMarkup(<UpdateChannelPicker value="dev" onChange={() => {}} busy={false} />);
  assert.match(radioTag(htmlDev, "dev"), /\schecked=""/);
  assert.doesNotMatch(radioTag(htmlDev, "stable"), /\schecked=""/);
});
