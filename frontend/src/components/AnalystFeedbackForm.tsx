"use client";

import { FormEvent, useState } from "react";
import {
  submitAiAnalysisFeedback,
  type AiAnalysis,
  type AnalystDecision,
  type AnalystFeedback,
} from "@/lib/api";

const DECISIONS: Array<{ value: AnalystDecision; label: string }> = [
  { value: "confirm_valid", label: "Confirm Valid" },
  { value: "mark_false_positive", label: "Mark False Positive" },
  { value: "needs_review", label: "Needs Review" },
];

export function AnalystFeedbackForm({
  token,
  findingId,
  analysis,
  onSubmitted,
}: {
  token: string;
  findingId: string;
  analysis: AiAnalysis;
  onSubmitted: (feedback: AnalystFeedback) => void;
}) {
  const [decision, setDecision] = useState<AnalystDecision>("needs_review");
  const [comment, setComment] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    setSuccess(null);
    try {
      const feedback = await submitAiAnalysisFeedback(token, findingId, {
        analysis_id: analysis.analysis_id,
        analyst_decision: decision,
        comment: comment.trim() || undefined,
      });
      onSubmitted(feedback);
      setComment("");
      setSuccess("Feedback recorded.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Feedback failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={submit}>
      <h3 className="section-title">Analyst Feedback</h3>
      <div className="tabs" role="group" aria-label="Analyst decision">
        {DECISIONS.map((item) => (
          <button
            key={item.value}
            type="button"
            className={decision === item.value ? "tab active" : "tab"}
            onClick={() => setDecision(item.value)}
          >
            {item.label}
          </button>
        ))}
      </div>
      <label>
        Optional analyst comment
        <textarea
          value={comment}
          onChange={(event) => setComment(event.target.value)}
          maxLength={2000}
          rows={3}
          placeholder="Add evidence or review context"
        />
      </label>
      {error ? <p className="error">{error}</p> : null}
      {success ? <p className="success">{success}</p> : null}
      <button type="submit" className="btn" disabled={submitting}>
        {submitting ? "Saving…" : "Submit feedback"}
      </button>
    </form>
  );
}
