import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AiSecurityInsights } from "@/components/AiSecurityInsights";
import {
  submitAiInsightFeedback,
  type AiSecurityInsight,
} from "@/lib/api";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, submitAiInsightFeedback: vi.fn() };
});

const insight: AiSecurityInsight = {
  insight_id: "insight-1",
  scan_analysis_id: "analysis-1",
  scan_id: "scan-1",
  title: "Concentrated asset risk",
  category: "risk_concentration",
  importance: "high",
  summary: "Existing findings concentrate deterministic risk.",
  supporting_evidence: ["risk_asset:0"],
  confidence: 0.82,
  recommended_action: "Review the referenced findings together.",
  requires_validation: true,
  created_at: "2026-08-20T00:00:00Z",
};

describe("AiSecurityInsights", () => {
  it("renders grounded insight and submits feedback", async () => {
    vi.mocked(submitAiInsightFeedback).mockResolvedValue({
      feedback_id: "feedback-1",
      insight_id: insight.insight_id,
      scan_id: insight.scan_id,
      analyst_decision: "requires_investigation",
      created_at: "2026-08-20T00:01:00Z",
    });
    render(<AiSecurityInsights token="token" insights={[insight]} />);

    expect(screen.getByText("AI-generated insight", { exact: false })).toBeInTheDocument();
    expect(screen.getByText("Concentrated asset risk")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Review this insight"));
    fireEvent.click(screen.getByRole("button", { name: "Requires Investigation" }));
    fireEvent.click(screen.getByRole("button", { name: "Submit insight feedback" }));

    await waitFor(() =>
      expect(submitAiInsightFeedback).toHaveBeenCalledWith(
        "token",
        "insight-1",
        { analyst_decision: "requires_investigation", comment: undefined }
      )
    );
  });
});
