"use client";

import { useState } from "react";
import {
  submitAiInsightFeedback,
  type AiInsightFeedbackDecision,
  type AiSecurityInsight,
} from "@/lib/api";

function importanceClass(value: string): string {
  if (value === "critical" || value === "high") return "badge status-failed";
  if (value === "medium") return "badge status-queued";
  return "badge status-completed";
}

function InsightFeedback({
  token,
  insight,
}: {
  token: string;
  insight: AiSecurityInsight;
}) {
  const [decision, setDecision] =
    useState<AiInsightFeedbackDecision>("helpful");
  const [comment, setComment] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const options: Array<[AiInsightFeedbackDecision, string]> = [
    ["helpful", "Helpful"],
    ["not_helpful", "Not Helpful"],
    ["incorrect", "Incorrect"],
    ["requires_investigation", "Requires Investigation"],
  ];

  async function submit() {
    setSubmitting(true);
    setMessage(null);
    try {
      await submitAiInsightFeedback(token, insight.insight_id, {
        analyst_decision: decision,
        comment: comment.trim() || undefined,
      });
      setComment("");
      setMessage("Feedback saved.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Feedback failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <details className="disclosure">
      <summary>Review this insight</summary>
      <div className="insight-feedback">
        <div className="tabs">
          {options.map(([value, label]) => (
            <button
              type="button"
              className={decision === value ? "tab active" : "tab"}
              key={value}
              onClick={() => setDecision(value)}
            >
              {label}
            </button>
          ))}
        </div>
        <label>
          Optional analyst comment
          <textarea
            rows={2}
            maxLength={2000}
            value={comment}
            onChange={(event) => setComment(event.target.value)}
          />
        </label>
        <button type="button" className="btn" disabled={submitting} onClick={submit}>
          {submitting ? "Saving…" : "Submit insight feedback"}
        </button>
        {message ? <p className="muted small">{message}</p> : null}
      </div>
    </details>
  );
}

export function AiSecurityInsights({
  token,
  insights,
}: {
  token: string;
  insights: AiSecurityInsight[];
}) {
  if (!insights.length) {
    return (
      <p className="muted">
        No AI-generated insights match these filters. Insights are generated
        from deterministic scan aggregates when an AI-enabled scan completes.
      </p>
    );
  }
  return (
    <div className="insight-grid">
      {insights.map((insight) => (
        <article className="insight-card" key={insight.insight_id}>
          <div className="insight-card-heading">
            <span className="eyebrow">AI-generated insight</span>
            <span className={importanceClass(insight.importance)}>
              {insight.importance}
            </span>
          </div>
          <h3>{insight.title}</h3>
          <p className="muted small">{insight.category.replaceAll("_", " ")}</p>
          <p>{insight.summary}</p>
          <div className="assessment-section">
            <h4>Recommended action</h4>
            <p>{insight.recommended_action}</p>
          </div>
          <p className="muted small">
            Confidence {insight.confidence.toFixed(2)}
            {insight.requires_validation ? " · human validation required" : ""}
          </p>
          <details className="disclosure">
            <summary>Supporting evidence</summary>
            <p className="muted small mono">
              {insight.supporting_evidence.join(", ")}
            </p>
          </details>
          <InsightFeedback token={token} insight={insight} />
        </article>
      ))}
    </div>
  );
}
