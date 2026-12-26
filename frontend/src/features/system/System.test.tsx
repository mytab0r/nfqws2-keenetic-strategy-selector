import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { BugReport } from "./System";

test("BugReport card renders without crashing", () => {
  const html = renderToStaticMarkup(<BugReport />);
  assert.ok(html.length > 0);
  assert.match(html, /Отчёты об ошибках/);
});
