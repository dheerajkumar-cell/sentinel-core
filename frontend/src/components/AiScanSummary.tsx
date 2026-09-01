import type { AiScanAnalysis } from "@/lib/api";

export function AiScanSummary({
  analysis,
}: {
  analysis: AiScanAnalysis | null;
}) {
  if (!analysis) {
    return (
      <p className="muted">
        Select a scan and click Analyse to generate its executive and technical
        intelligence summary.
      </p>
    );
  }
  if (!analysis.scan_summary) {
    return (
      <p className="muted">
        AI scan intelligence is {analysis.status}
        {analysis.failure_reason ? ` · ${analysis.failure_reason}` : ""}.
      </p>
    );
  }
  const summary = analysis.scan_summary;
  return (
    <div className="scan-intelligence">
      <div className="assessment-lead">
        <span className="eyebrow">Overall assessment</span>
        <p>{summary.overall_assessment}</p>
      </div>
      <div className="row-2 panels">
        <section className="assessment-section">
          <h3>Executive Summary</h3>
          <p>{summary.executive_summary}</p>
        </section>
        <section className="assessment-section">
          <h3>Technical Summary</h3>
          <p>{summary.technical_summary}</p>
        </section>
      </div>
      <div className="row-2 panels">
        <section className="assessment-section">
          <h3>Key Risk Areas</h3>
          <ul>
            {summary.key_risk_areas.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </section>
        <section className="assessment-section">
          <h3>Priority Actions</h3>
          <ol>
            {summary.priority_actions.map((item) => <li key={item}>{item}</li>)}
          </ol>
        </section>
      </div>
      <details className="disclosure">
        <summary>Supporting evidence</summary>
        <p className="muted small mono">
          {summary.supporting_evidence.join(", ")}
        </p>
      </details>
    </div>
  );
}
