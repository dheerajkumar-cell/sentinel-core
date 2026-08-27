import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AnalystFeedbackForm } from "@/components/AnalystFeedbackForm";
import { submitAiAnalysisFeedback, type AiAnalysis } from "@/lib/api";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, submitAiAnalysisFeedback: vi.fn() };
});

const analysis: AiAnalysis = {
  analysis_id: "analysis-1",
  finding_id: "finding-1",
  classification: "needs_review",
  confidence: 0.5,
  reason_codes: ["scanner_evidence_present"],
  explanation: "Review required.",
  supporting_evidence: ["finding:evidence"],
  requires_human_review: true,
  provider: "local",
  model: "gemma3:4b",
  analysis_type: "finding_analysis",
  schema_version: "2.0.0",
  context_version: "1.0.0",
  prompt_schema_version: "1.0.0",
  created_at: "2026-08-20T00:00:00Z",
  status: "completed",
};

describe("AnalystFeedbackForm", () => {
  it("submits analyst decision and comment", async () => {
    const submitted = {
      feedback_id: "feedback-1",
      finding_id: "finding-1",
      analysis_id: "analysis-1",
      analyst_decision: "mark_false_positive" as const,
      comment: "Scanner evidence is stale.",
      created_at: "2026-08-20T00:02:00Z",
    };
    vi.mocked(submitAiAnalysisFeedback).mockResolvedValue(submitted);
    const onSubmitted = vi.fn();
    render(
      <AnalystFeedbackForm
        token="token"
        findingId="finding-1"
        analysis={analysis}
        onSubmitted={onSubmitted}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: "Mark False Positive" }));
    fireEvent.change(screen.getByLabelText("Optional analyst comment"), {
      target: { value: "Scanner evidence is stale." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Submit feedback" }));

    await waitFor(() =>
      expect(submitAiAnalysisFeedback).toHaveBeenCalledWith(
        "token",
        "finding-1",
        {
          analysis_id: "analysis-1",
          analyst_decision: "mark_false_positive",
          comment: "Scanner evidence is stale.",
        }
      )
    );
    expect(onSubmitted).toHaveBeenCalledWith(submitted);
    expect(await screen.findByText("Feedback recorded.")).toBeInTheDocument();
  });
});
