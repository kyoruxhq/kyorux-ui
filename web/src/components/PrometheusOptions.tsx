import { useState } from "react";
import { useMetricsStatus, useSetMetricsCollection } from "../lib/metrics";

function prometheusExample(endpoint: string): string | null {
  // Only accept a Status API origin followed by /metrics. Keep credentials and
  // URL parameters out of the generated configuration.
  if (!/^https?:\/\/(?:[a-z\d_.-]+|\[[a-f\d:.]+\])(?::\d+)?\/metrics$/i.test(endpoint)) return null;
  let url: URL;
  try { url = new URL(endpoint); } catch { return null; }
  if (url.pathname !== "/metrics") return null;
  return `scrape_configs:
  - job_name: gateway
    scheme: ${url.protocol.slice(0, -1)}
    metrics_path: /metrics
    static_configs:
      - targets: [${JSON.stringify(url.host)}]
`;
}

export function PrometheusOptions({ connectionId, isAdmin }: { connectionId: string; isAdmin: boolean }) {
  const status = useMetricsStatus(connectionId);
  const collect = useSetMetricsCollection(connectionId);
  const [endpoint, setEndpoint] = useState("");
  const [copyMessage, setCopyMessage] = useState("");
  const example = prometheusExample(endpoint.trim());
  const invalid = endpoint.trim() !== "" && example === null;

  async function copyExample() {
    if (!example) return;
    try {
      await navigator.clipboard.writeText(example);
      setCopyMessage("Copied.");
    } catch {
      setCopyMessage("Clipboard unavailable. Select and copy the example.");
    }
  }

  return (
    <>
      <h3>KyUI dashboard</h3>
      {status.isPending && <p className="muted small">Loading collection setting…</p>}
      {status.isError && <p className="error" role="alert">Could not load the collection setting. {status.error.message}{" "}
        <button type="button" className="btn-ghost" disabled={status.isFetching} onClick={() => void status.refetch()}>Retry</button>
      </p>}
      {status.isSuccess && (
        <label className="check"><input type="checkbox" checked={status.data.collect}
          disabled={!isAdmin || collect.isPending} aria-describedby="kyui-collection-help"
          onChange={(event) => collect.mutate(event.target.checked)} /> Show metrics in KyUI</label>
      )}
      <p id="kyui-collection-help" className="muted small">
        {isAdmin ? "Changes apply immediately to this connection." : "A console administrator can change collection for this connection."}{" "}
        Traffic charts require the global plugin and its traffic metric options. You can enable those under Dashboard → Traffic.
      </p>
      {collect.isError && <p className="error" role="alert">{collect.error.message}</p>}

      <details className="advanced">
        <summary>External Prometheus</summary>
        <p className="muted small">Keep the global plugin enabled to export traffic metrics. Use a Status API URL reachable from Prometheus and apply the example there. Scrape each gateway node separately.</p>
        <p className="muted small">If the Status API is disabled or unreachable from Prometheus, set <code>KONG_STATUS_LISTEN</code> on each gateway node to listen on the monitoring network. Use the <code>ssl</code> listener option for HTTPS.</p>
        <div className="field">
          <label htmlFor="prometheus-status-endpoint">Status API /metrics URL</label>
          <input id="prometheus-status-endpoint" className="mono" inputMode="url" autoComplete="off" spellCheck={false}
            placeholder="http://gateway.internal:8007/metrics" value={endpoint} aria-invalid={invalid}
            aria-describedby={invalid ? "prometheus-endpoint-error" : undefined}
            onKeyDown={(event) => { if (event.key === "Enter") event.preventDefault(); }}
            onChange={(event) => { setEndpoint(event.target.value); setCopyMessage(""); }} />
          {invalid && <span id="prometheus-endpoint-error" className="error">Enter an HTTP or HTTPS URL ending in /metrics, without credentials, a query or a fragment.</span>}
        </div>
        {example && (
          <div className="field">
            <label htmlFor="prometheus-example">prometheus.yml example</label>
            <textarea id="prometheus-example" value={example} readOnly rows={7} spellCheck={false} />
            <div className="row">
              <button type="button" className="btn-secondary" onClick={() => void copyExample()}>Copy example</button>
              <span className="muted small" role="status">{copyMessage}</span>
            </div>
          </div>
        )}
      </details>
    </>
  );
}
