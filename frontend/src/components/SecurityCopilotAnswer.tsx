import Link from "next/link";
import type { CopilotEvidence, CopilotTurn } from "@/lib/api";
import { confidenceLabel, humanizeKey, intentLabel } from "@/lib/labels";

function evidenceHref(item: CopilotEvidence): string | null {
  if (item.finding_id) return `/ai-analysis?finding=${item.finding_id}`;
  if (item.scan_id) return `/vulnerability?scan=${item.scan_id}`;
  return null;
}

function evidenceFacts(item: CopilotEvidence): Array<[string, string]> {
  const preferred = [
    "asset",
    "severity",
    "cve",
    "risk_score",
    "priority",
    "epss",
    "cisa_kev",
    "finding_count",
    "cumulative_risk",
  ];
  const rows: Array<[string, string]> = [];
  for (const key of preferred) {
    const value = item.facts[key];
    if (value == null || value === "") continue;
    rows.push([humanizeKey(key), String(value)]);
  }
  return rows;
}

export function SecurityCopilotAnswer({
  turn,
  evidence,
}: {
  turn: CopilotTurn;
  evidence: CopilotEvidence[];
}) {
  const referenced = turn.answer.evidence_references
    .map((id) => evidence.find((item) => item.evidence_id === id))
    .filter((item): item is CopilotEvidence => Boolean(item));

  return (
    <section className="card copilot-answer" aria-live="polite">
      <div className="section-heading">
        <div>
          <span className="eyebrow">Grounded Copilot answer</span>
          <h2 className="section-title">{intentLabel(turn.plan.intent)}</h2>
        </div>
        <span
          className={
            turn.status === "unavailable"
              ? "badge status-failed"
              : turn.status === "partial"
                ? "badge status-queued"
                : "badge status-completed"
          }
        >
          {humanizeKey(turn.status)}
        </span>
      </div>

      <p className="muted small">{turn.user_question}</p>

      <div className="assessment-lead">
        <p>{turn.answer.answer}</p>
      </div>

      {turn.answer.key_points.length ? (
        <div className="assessment-section">
          <h3>Key points</h3>
          <ul>
            {turn.answer.key_points.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </div>
      ) : null}

      <div className="context-strip copilot-metrics">
        <div>
          <span>Confidence</span>
          <strong>{confidenceLabel(turn.answer.confidence)}</strong>
        </div>
        <div>
          <span>Answer type</span>
          <strong>{humanizeKey(turn.answer.answer_type)}</strong>
        </div>
        <div>
          <span>Human validation</span>
          <strong>{turn.answer.requires_validation ? "required" : "not required"}</strong>
        </div>
      </div>

      {turn.answer.limitations.length ? (
        <div className="assessment-section">
          <h3>Limitations</h3>
          <ul>
            {turn.answer.limitations.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </div>
      ) : null}

      <details className="disclosure" open>
        <summary>Supporting evidence ({referenced.length})</summary>
        <div className="copilot-evidence-list">
          {referenced.length ? referenced.map((item) => {
            const href = evidenceHref(item);
            const facts = evidenceFacts(item);
            return (
              <article className="evidence-item" key={item.evidence_id}>
                <div>
                  <span className="badge">{humanizeKey(item.evidence_type)}</span>
                </div>
                <p>{href ? <Link href={href}>{item.title}</Link> : item.title}</p>
                {facts.length ? (
                  <ul className="muted small">
                    {facts.map(([label, value]) => (
                      <li key={`${item.evidence_id}-${label}`}>
                        {label}: {value}
                      </li>
                    ))}
                  </ul>
                ) : null}
                <details className="disclosure">
                  <summary>Technical details</summary>
                  <pre className="json-block">
                    {JSON.stringify(item.facts, null, 2)}
                  </pre>
                </details>
              </article>
            );
          }) : (
            <p className="muted small">No evidence was available for this answer.</p>
          )}
        </div>
      </details>

      <details className="disclosure">
        <summary>Model and retrieval metadata</summary>
        <p className="muted small">
          {turn.provider}/{turn.model} · prompt {turn.prompt_version} · context{" "}
          {turn.context_version}
          {turn.reused ? " · cached grounded answer reused" : ""}
        </p>
      </details>
    </section>
  );
}
