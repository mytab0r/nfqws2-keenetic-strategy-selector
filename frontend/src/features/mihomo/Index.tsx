import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { usePoll } from "@/lib/hooks";

export default function MihomoIndex() {
  const [status, setStatus] = useState<{ running?: boolean; version?: string } | null>(null);
  const [nodes, setNodes] = useState<string[]>([]);
  const [groups, setGroups] = useState<string[]>([]);
  const [rules, setRules] = useState<string[]>([]);

  useEffect(() => {
    async function fetchStatus() {
      try {
        const result = await fetch("/api/mihomo/status", {
          credentials: "omit",
        });
        if (!result.ok) throw new Error("mihomo not found");
        const data = await result.json();
        setStatus({
          running: data.running,
          version: data.version,
        });
        setNodes(data.proxies || []);
        setGroups(data.groups || []);
        setRules(data.rules || []);
      } catch (e) {
        // mihomo not installed or not running
      }
    }

    fetchStatus();
    usePoll(() => fetchStatus(), 10000);
  }, []);

  return (
    <Card title="Mihomo" sub="Proxy & DNS routing via Mihomo engine">
      <p className="text-xs text-muted mb-4">
        {status?.running ? (
          "Mihomo running" + (status.version ? ` v${status.version}` : "")
        ) : "Mihomo not running"}
      </p>

      {status?.running && (
        <Card title="Nodes" sub={nodes.length > 0 ? undefined : "no nodes configured"}>
          <ul className="space-y-1 text-sm">
            {nodes.map((n, i) => (
              <li key={i} className="text-muted">
                {n}
              </li>
            ))}
            {nodes.length === 0 && (
              <li className="text-muted text-xs italic">No nodes</li>
            )}
          </ul>
        </Card>
      )}

      {status?.running && (
        <Card title="Groups" sub={groups.length > 0 ? undefined : "no groups configured"}>
          <ul className="space-y-1 text-sm">
            {groups.map((g, i) => (
              <li key={i} className="text-muted">
                {g}
              </li>
            ))}
            {groups.length === 0 && (
              <li className="text-muted text-xs italic">No groups</li>
            )}
          </ul>
        </Card>
      )}

      {status?.running && (
        <Card title="Rules" sub={rules.length > 0 ? undefined : "no rules configured"}>
          <ul className="space-y-1 text-sm">
            {rules.map((r, i) => (
              <li key={i} className="text-muted">
                {r}
              </li>
            ))}
            {rules.length === 0 && (
              <li className="text-muted text-xs italic">No rules</li>
            )}
          </ul>
        </Card>
      )}

      {status?.running && (
        <div className="mt-4">
          <Button
            variant="default"
            onClick={() => {
              // TODO: implement restart
            }}
            disabled={true}
          >
            Restart
          </Button>
          <span className="ml-2 text-xs text-muted">(not implemented)</span>
        </div>
      )}

      {!status?.running && (
        <p className="mt-3 text-xs text-warn" role="status">
          Mihomo not installed or not running. Install mihomo to use this tab.
        </p>
      )}
    </Card>
  );
}