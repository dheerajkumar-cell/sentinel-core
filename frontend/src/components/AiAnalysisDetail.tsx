"use client";

import Link from "next/link";
import { AnalystFeedbackForm } from "@/components/AnalystFeedbackForm";
import {
  KevCell,
  epssLabel,
  priorityClass,
  riskPriority,
  riskScoreLabel,
} from "@/components/FindingDetailCard";
import type {
  AiAnalysis,
  AiAnalysisDetailResponse,
  AnalystFeedback,
} from "@/lib/api";
import { classificationLabel, confidenceLabel, humanizeKey } from "@/lib/labels";

export function aiClassificationClass(value?: string | null): string {
  switch (value) {
    case "likely_valid":
      return "badge status-failed";
    case "needs_review":
      return "badge status-queued";
    case "likely_false_positive":
      return "badge status-completed";
    default:
      return "badge";
  }
}

function formatDate(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? value : date.toLocaleString();
}

function evidenceImpactClass(impact: string): string {
  if (impact === "supports") return "badge status-completed";
  if (impact === "weakens") return "badge status-failed";
  return "badge status-queued";
}

function AnalysisAssessment({ analysis }: { analysis: AiAnalysis }) {
  if (analysis.status === "unavailable") {
    return (
      <p className="muted">
        AI analysis unavailable
        {analysis.failure_reason ? ` · ${analysis.failure_reason}` : ""}.
        The original finding remains unchanged.
      </p>
    );
  }
  const detail = analysis.detailed_assessment;
  const findingAnalysis = analysis.finding_analysis;
  if (findingAnalysis) {
    const signalGroups = [
      ["Supporting signals", findingAnalysis.evidence_analysis.supporting_signals],
      [
        "Missing or weak signals",
        findingAnalysis.evidence_analysis.missing_or_weak_signals,
      ],
    ] as const;
    return (
      <>
        <div className="grid" style={{ marginBottom: "1rem" }}>
          <div className="stat-card">
            <div className="label">Classification</div>
            <div className="value" style={{ fontSize: "1rem" }}>
              <span className={aiClassificationClass(findingAnalysis.classification)}>
                {classificationLabel(findingAnalysis.classification)}
              </span>
            </div>
          </div>
          <div className="stat-card">
            <div className="label">AI confidence</div>
            <div className="value" style={{ fontSize: "1.1rem" }}>
              {confidenceLabel(findingAnalysis.confidence)}
            </div>
          </div>
          <div className="stat-card">
            <div className="label">Human review</div>
            <div className="value" style={{ fontSize: "1.1rem" }}>
              {findingAnalysis.requires_human_review ? "required" : "not required"}
            </div>
          </div>
        </div>
        <div className="assessment-body">
          <div className="assessment-lead">
            <span className="eyebrow">Summary</span>
            <p>{findingAnalysis.summary}</p>
          </div>
          {signalGroups.map(([label, signals]) => (
            <div className="assessment-section" key={label}>
              <h4>{label}</h4>
              {signals.length ? (
                <ul>
                  {signals.map((signal) => (
                    <li key={`${label}-${signal.summary}`}>
                      {signal.summary}
                      <div className="muted small mono">
                        {signal.evidence_references.join(", ")}
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="muted small">None identified.</p>
              )}
            </div>
          ))}
          <div className="assessment-section">
            <h4>Environment context</h4>
            <p>{findingAnalysis.environment_context}</p>
          </div>
          <div className="assessment-section">
            <h4>Risk explanation</h4>
            <p>{findingAnalysis.risk_explanation.summary}</p>
            {findingAnalysis.risk_explanation.factors.length ? (
              <ul>
                {findingAnalysis.risk_explanation.factors.map((factor) => (
                  <li key={factor.factor}>
                    <strong>{factor.factor}:</strong> {factor.explanation}
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
          <div className="assessment-section">
            <h4>Analyst verification steps</h4>
            <ol>
              {findingAnalysis.verification_steps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </div>
          <div className="assessment-section">
            <h4>Potential impact</h4>
            <p>{findingAnalysis.potential_impact.assessment}</p>
            <span className="badge status-queued">
              {humanizeKey(findingAnalysis.potential_impact.certainty)}
            </span>
          </div>
          <div className="assessment-section">
            <h4>Suggested remediation</h4>
            <p>{findingAnalysis.remediation.summary}</p>
            {findingAnalysis.remediation.steps.length ? (
              <ul>
                {findingAnalysis.remediation.steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            ) : null}
            <p className="muted small">
              {findingAnalysis.remediation.evidence_based
                ? "Evidence-based guidance"
                : "Insufficient evidence for specific remediation"}
            </p>
          </div>
        </div>
        <details className="disclosure">
          <summary>Grounding details</summary>
          <p className="muted small">
            Reason codes: {findingAnalysis.reason_codes.join(", ")}
          </p>
          <p className="muted small">
            Supporting evidence: {findingAnalysis.supporting_evidence.join(", ")}
          </p>
          <p className="muted small">
            Context fingerprint: {analysis.context_fingerprint || "—"}
          </p>
        </details>
      </>
    );
  }
  return (
    <>
      <div className="grid" style={{ marginBottom: "1rem" }}>
        <div className="stat-card">
          <div className="label">Classification</div>
          <div className="value" style={{ fontSize: "1rem" }}>
            <span className={aiClassificationClass(analysis.classification)}>
              {classificationLabel(analysis.classification)}
            </span>
          </div>
        </div>
        <div className="stat-card">
          <div className="label">AI confidence</div>
          <div className="value" style={{ fontSize: "1.1rem" }}>
            {confidenceLabel(analysis.confidence)}
          </div>
        </div>
        <div className="stat-card">
          <div className="label">Human review</div>
          <div className="value" style={{ fontSize: "1.1rem" }}>
            {analysis.requires_human_review ? "required" : "not required"}
          </div>
        </div>
      </div>
      {detail ? (
        <div className="assessment-body">
          <div className="assessment-lead">
            <span className="eyebrow">Executive assessment</span>
            <p>{detail.executive_summary}</p>
          </div>

          <div>
            <h4>Evidence reasoning</h4>
            <div className="evidence-list">
              {detail.evidence_analysis.map((item) => (
                <div
                  className="evidence-item"
                  key={`${item.evidence_id}-${item.impact}`}
                >
                  <div>
                    <span className={evidenceImpactClass(item.impact)}>
                      {item.impact}
                    </span>
                    <code className="mono small">{item.evidence_id}</code>
                  </div>
                  <p>{item.interpretation}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="assessment-section">
            <h4>Risk interpretation</h4>
            <p>{detail.risk_interpretation}</p>
          </div>

          <div className="assessment-section">
            <h4>Known uncertainty</h4>
            <ul>
              {detail.uncertainties.map((item) => <li key={item}>{item}</li>)}
            </ul>
          </div>

          <div className="assessment-section">
            <h4>Analyst next steps</h4>
            <ol>
              {detail.analyst_next_steps.map((item) => <li key={item}>{item}</li>)}
            </ol>
          </div>

          <div className="assessment-section">
            <h4>Remediation guidance</h4>
            <ul>
              {detail.remediation_guidance.map((item) => <li key={item}>{item}</li>)}
            </ul>
          </div>
        </div>
      ) : (
        <div className="assessment-lead">
          <span className="eyebrow">Assessment</span>
          <p>{analysis.explanation || "No explanation supplied."}</p>
        </div>
      )}
      <details className="disclosure">
        <summary>Grounding details</summary>
        <p className="muted small">
          Reason codes: {analysis.reason_codes.join(", ") || "—"}
        </p>
        <p className="muted small">
          Supporting evidence: {analysis.supporting_evidence.join(", ") || "—"}
        </p>
        {detail ? (
          <p className="muted small">
            Model rationale: {analysis.explanation || "—"}
          </p>
        ) : null}
      </details>
    </>
  );
}

export function AiAnalysisDetail({
  token,
  detail,
  onClose,
  onFeedback,
}: {
  token: string;
  detail: AiAnalysisDetailResponse;
  onClose: () => void;
  onFeedback: (feedback: AnalystFeedback) => void;
}) {
  const { analysis, finding } = detail;
  const risk = finding.risk;
  const priority = riskPriority(risk);
  const breakdown = risk?.score_breakdown;

  return (
    <div className="analysis-detail-backdrop" role="presentation">
      <div
        className="analysis-detail-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="analysis-detail-title"
      >
      <div className="detail-header">
        <div>
          <div className="muted small">Finding review</div>
          <h2 id="analysis-detail-title">{finding.title}</h2>
        </div>
        <div className="detail-actions">
          <Link
            className="btn-ghost btn-small"
            href={`/security-copilot?finding=${finding.finding_id}${
              finding.scan_id ? `&scan=${finding.scan_id}` : ""
            }&q=${encodeURIComponent("Why is this finding high risk?")}`}
          >
            Ask Copilot about this finding
          </Link>
          <button type="button" className="btn-ghost btn-small" onClick={onClose}>
            Close
          </button>
        </div>
      </div>

      <div className="detail-columns">
      <section className="detail-section original-data">
        <div
          className="detail-section-heading"
        >
          <h3 className="section-title">
            Original Finding Data
          </h3>
          <span className="badge">{finding.severity}</span>
        </div>
        <p className="muted">
          Asset{" "}
          <span className="mono">{finding.asset || finding.asset_id}</span> · scanner{" "}
          {finding.scanner}
          {finding.affected_port != null ? ` · port ${finding.affected_port}` : ""}
        </p>
        <p>{finding.description}</p>
        <p className="muted small">Evidence: {finding.evidence || "—"}</p>
        <p>
          {finding.cve ? <span className="badge">{finding.cve}</span> : null}
          {finding.cwe ? <span className="badge">{finding.cwe}</span> : null}
        </p>

        <h3 className="section-title compact-title">Threat &amp; Risk Context</h3>
        <div className="context-strip">
          <div><span>Risk</span><strong>{riskScoreLabel(risk)}</strong></div>
          <div><span>Priority</span>{priority ? (
            <span className={priorityClass(priority)}>{priority}</span>
          ) : "—"}</div>
          <div><span>CISA KEV</span><KevCell ti={finding.threat_intelligence} /></div>
          <div><span>EPSS</span><strong>{epssLabel(finding.threat_intelligence)}</strong></div>
        </div>
        {breakdown ? (
          <details className="disclosure">
            <summary>
              Risk Breakdown
            </summary>
            <ul className="muted small">
              <li>Severity: {breakdown.severity_contribution ?? "—"}</li>
              <li>EPSS: {breakdown.epss_contribution ?? "—"}</li>
              <li>CISA KEV: {breakdown.kev_contribution ?? "—"}</li>
              <li>Exposure: {breakdown.exposure_contribution ?? "—"}</li>
              <li>
                Asset criticality:{" "}
                {breakdown.asset_criticality_contribution ?? "—"}
              </li>
              <li>
                Evidence/confidence:{" "}
                {breakdown.evidence_confidence_adjustment ?? "—"}
              </li>
            </ul>
          </details>
        ) : null}
      </section>

      <section className="detail-section ai-data">
        <h3 className="section-title">AI Generated Analysis</h3>
        <p className="muted small">
          Generated assessment only. It does not modify the original finding,
          threat intelligence, or risk score.
        </p>
        <AnalysisAssessment analysis={analysis} />

        <details className="disclosure">
          <summary>Model information</summary>
          <p className="muted small">
            Provider {analysis.provider} · model {analysis.model}
            {analysis.model_version ? ` · version ${analysis.model_version}` : ""}
            {" · "}schema {analysis.prompt_schema_version}
            {" · "}{formatDate(analysis.created_at)}
          </p>
        </details>

        <AnalystFeedbackForm
          token={token}
          findingId={finding.finding_id}
          analysis={analysis}
          onSubmitted={onFeedback}
        />
        {detail.feedback.length ? (
          <>
            <h3 className="section-title">Feedback History</h3>
            <ul className="muted small">
              {detail.feedback.map((item) => (
                <li key={item.feedback_id}>
                  {item.analyst_decision} · {formatDate(item.created_at)}
                  {item.comment ? ` · ${item.comment}` : ""}
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </section>
      </div>
      </div>
    </div>
  );
}
