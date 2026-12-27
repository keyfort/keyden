import { ArrowRight } from "lucide-react";
import type { AuditEvent } from "../api/client";
import { Badge, decisionTone } from "./Badge";
import { CopyButton } from "./CopyButton";
import { Sheet } from "./ui/sheet";

interface AuditEventSheetProps {
  event: AuditEvent | null;
  onClose: () => void;
  onFilterSimilar?: (eventName: string) => void;
}

function outcomeText(extra: Record<string, string>): string {
  if (extra.outcome === "answered") return `The API answered with ${extra.status}`;
  if (extra.outcome === "not_sent") return "The call was not sent";
  return `Unknown: ${extra.reason ?? "no answer was seen"}. The call may have taken effect.`;
}

export function AuditEventSheet({ event, onClose, onFilterSimilar }: AuditEventSheetProps) {
  const decision = event ? event.decision ?? event.extra?.decision ?? null : null;

  return (
    <Sheet
      open={event !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title="Audit event"
      description={event?.event}
      footer={
        event && onFilterSimilar ? (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              const name = event.event;
              onClose();
              onFilterSimilar(name);
            }}
          >
            Filter similar in Audit Log <ArrowRight size={13} />
          </button>
        ) : undefined
      }
    >
      {event && (
        <>
          <div className="kv-list">
            <div className="kv-key">Timestamp</div>
            <div className="kv-val mono">{event.ts}</div>
            <div className="kv-key">Principal</div>
            <div className="kv-val mono row-gap">
              <span>{event.principal_id ?? "—"}</span>
              {event.principal_id && <CopyButton value={event.principal_id} label="Copy principal ID" />}
            </div>
            <div className="kv-key">Decision</div>
            <div className="kv-val">
              {decision ? <Badge tone={decisionTone(decision)}>{decision}</Badge> : "—"}
            </div>
            {event.extra?.outcome && (
              <>
                <div className="kv-key">Outcome</div>
                <div className="kv-val" style={{ wordBreak: "normal" }}>{outcomeText(event.extra)}</div>
              </>
            )}
            <div className="kv-key">Secret ref</div>
            <div className="kv-val mono">{event.secret_ref ?? event.extra?.secret_ref ?? "—"}</div>
            <div className="kv-key">Matched rule</div>
            <div className="kv-val mono">{event.matched_rule ?? "—"}</div>
            {event.request_id && (
              <>
                <div className="kv-key">Request ID</div>
                <div className="kv-val mono row-gap">
                  <span>{event.request_id}</span>
                  <CopyButton value={event.request_id} label="Copy request ID" />
                </div>
              </>
            )}
            <div className="kv-key">Chain hash</div>
            <div className="kv-val mono row-gap">
              <span>{event.hash ?? "—"}</span>
              {event.hash && <CopyButton value={event.hash} label="Copy chain hash" />}
            </div>
            {event.prev_hash && (
              <>
                <div className="kv-key">Prev hash</div>
                <div className="kv-val mono">{event.prev_hash}</div>
              </>
            )}
          </div>

          <div>
            <div className="row-between" style={{ marginBottom: 8 }}>
              <h4 className="card-title">Raw event JSON</h4>
              <CopyButton value={JSON.stringify(event, null, 2)} label="Copy JSON" />
            </div>
            <pre className="code-block">{JSON.stringify(event, null, 2)}</pre>
          </div>
        </>
      )}
    </Sheet>
  );
}
