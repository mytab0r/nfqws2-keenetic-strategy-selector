import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { MihomoContent } from "./Index";

const noop = () => {};

test("MihomoContent renders loading state", () => {
  const html = renderToStaticMarkup(<MihomoContent status={null} loading error={null} busy={false} onRetry={noop} />);
  assert.match(html, /Загрузка статуса/);
});

test("MihomoContent renders error state with retry button", () => {
  const html = renderToStaticMarkup(<MihomoContent status={null} loading={false} error="boom" busy={false} onRetry={noop} />);
  assert.match(html, /boom/);
  assert.match(html, /Повторить/);
});

test("MihomoContent disables retry button while busy", () => {
  const html = renderToStaticMarkup(<MihomoContent status={null} loading={false} error="boom" busy={true} onRetry={noop} />);
  assert.match(html, /Повторяю…/);
  assert.match(html, /disabled/);
});

test("MihomoContent renders not-running state", () => {
  const html = renderToStaticMarkup(<MihomoContent status={{ running: false }} loading={false} error={null} busy={false} onRetry={noop} />);
  assert.match(html, /not installed or not running/);
});

test("MihomoContent lists nodes, groups and rules when running", () => {
  const html = renderToStaticMarkup(
    <MihomoContent
      status={{ running: true, version: "1.19.0", proxies: ["node-a"], groups: ["group-a"], rules: ["MATCH,DIRECT"] }}
      loading={false}
      error={null}
      busy={false}
      onRetry={noop}
    />,
  );
  assert.match(html, /v1\.19\.0/);
  assert.match(html, /node-a/);
  assert.match(html, /group-a/);
  assert.match(html, /MATCH,DIRECT/);
});

test("MihomoContent shows empty states", () => {
  const html = renderToStaticMarkup(
    <MihomoContent status={{ running: true, version: "1.19.0" }} loading={false} error={null} busy={false} onRetry={noop} />,
  );
  assert.match(html, /No nodes/);
  assert.match(html, /No groups/);
  assert.match(html, /No rules/);
});
