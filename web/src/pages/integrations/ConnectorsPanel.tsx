import { useCallback, useEffect, useState } from "react";
import { AlertCircle } from "lucide-react";
import type { ConnectorItem, KeydenClient } from "../../api/client";
import { Badge } from "../../components/Badge";
import { EmptyState } from "../../components/ui/empty-state";
import { TableSkeleton } from "../../components/ui/list-state";

interface ConnectorsPanelProps {
  client: KeydenClient;
  onCount: (count: number) => void;
}

export function ConnectorsPanel({ client, onCount }: ConnectorsPanelProps) {
  const [connectors, setConnectors] = useState<ConnectorItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.listConnectors();
      setConnectors(res.data);
      onCount(res.data.length);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to probe connectors");
    } finally {
      setLoading(false);
    }
  }, [client, onCount]);

  useEffect(() => {
    void load();
  }, [load]);

  const unhealthy = connectors.filter((c) => c.status !== "ok").length;

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">Live secret connector health</h2>
          <p className="card-desc">
            Executes a metadata-only <span className="mono">list(&quot;&quot;)</span> probe per
            configured backend — secret values are never read or returned.
          </p>
        </div>
        {connectors.length > 0 && (
          <Badge tone={unhealthy > 0 ? "deny" : "allow"}>
            {unhealthy > 0
              ? `${unhealthy} unhealthy`
              : `${connectors.length}/${connectors.length} healthy`}
          </Badge>
        )}
      </div>

      {error && (
        <div className="card-body">
          <div className="banner banner-deny">
            <AlertCircle size={15} />
            <span>{error}</span>
          </div>
        </div>
      )}

      {loading ? (
        <TableSkeleton columns={3} rows={3} label="Probing secret backends" />
      ) : connectors.length === 0 ? (
        <EmptyState
          title="No secret connectors."
          description="Configure Vault, AWS, or a static backend so the broker can fetch credentials."
        />
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Backend</th>
                <th>Health</th>
                <th>Probe detail</th>
              </tr>
            </thead>
            <tbody>
              {connectors.map((c) => (
                <tr key={c.backend}>
                  <td className="cell-primary mono">{c.backend}</td>
                  <td>
                    <Badge tone={c.status === "ok" ? "allow" : "deny"}>
                      {c.status === "ok" ? "Healthy" : "Error"}
                    </Badge>
                  </td>
                  <td className="mono">{c.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
