import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import AiAnalysisPage from "@/app/ai-analysis/page";
import {
  analyzeAiScan,
  getAiScanAnalysis,
  listAiAnalyses,
  listAiInsights,
} from "@/lib/api";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/ai-analysis",
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    getStoredToken: () => "token",
    listAiAnalyses: vi.fn(),
    listAiInsights: vi.fn(),
    analyzeAiScan: vi.fn(),
    getAiScanAnalysis: vi.fn().mockResolvedValue({
      scan_id: "scan-1",
      status: "available",
      scan_summary: {
        overall_assessment: "Existing aggregate assessment.",
        executive_summary: "Executive summary.",
        technical_summary: "Technical summary.",
        key_risk_areas: [],
        priority_actions: [],
        supporting_evidence: [],
      },
      insights: [],
    }),
    listVulnerabilityScans: vi.fn().mockResolvedValue({
      items: [
        {
          scan_id: "scan-1",
          status: "completed",
          progress: 100,
          name: "perimeter-check",
          target: "example.com",
          created_at: "2026-08-31T00:00:00Z",
        },
      ],
      total: 1,
      limit: 50,
      offset: 0,
    }),
  };
});

describe("AI Analysis page", () => {
  it("renders live API overview and empty state", async () => {
    vi.mocked(listAiAnalyses).mockResolvedValue({
      overview: {
        total_analyzed: 3,
        likely_valid: 1,
        needs_review: 1,
        likely_false_positive: 0,
        unavailable: 1,
        average_confidence: 0.74,
        high_importance_insights: 0,
        requires_validation: 0,
      },
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });
    vi.mocked(listAiInsights).mockResolvedValue({
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });
    render(<AiAnalysisPage />);

    expect(
      await screen.findByRole("heading", { level: 1, name: "AI Intelligence" })
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(listAiAnalyses).toHaveBeenCalledWith(
        "token",
        expect.objectContaining({ scan_id: "scan-1" })
      )
    );
    await waitFor(() =>
      expect(listAiInsights).toHaveBeenCalledWith(
        "token",
        expect.objectContaining({ scan_id: "scan-1" })
      )
    );
    expect(await screen.findByRole("option", { name: /perimeter-check/ })).toBeInTheDocument();
    expect(screen.getByLabelText("Scan")).toHaveValue("scan-1");
    expect(screen.getByText("Total analyzed")).toBeInTheDocument();
    expect(screen.getByText("High-importance insights")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Finding Analysis" }));
    expect(
      await screen.findByText(/No AI analyses match/)
    ).toBeInTheDocument();
  });

  it("calls the AI model when Analyse is clicked", async () => {
    vi.mocked(listAiAnalyses).mockResolvedValue({
      overview: {
        total_analyzed: 0,
        likely_valid: 0,
        needs_review: 0,
        likely_false_positive: 0,
        unavailable: 0,
        average_confidence: 0,
        high_importance_insights: 0,
        requires_validation: 0,
      },
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });
    vi.mocked(listAiInsights).mockResolvedValue({
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });
    vi.mocked(getAiScanAnalysis).mockResolvedValue(null);
    vi.mocked(analyzeAiScan).mockResolvedValue({
      analysis_id: "analysis-1",
      scan_id: "scan-1",
      status: "available",
      provider: "local",
      model: "gemma4:e4b",
      prompt_version: "1.0.0",
      schema_version: "1.0.0",
      context_version: "1.0.0",
      context_fingerprint: "a".repeat(64),
      created_at: "2026-08-31T00:00:00Z",
      scan_summary: {
        overall_assessment: "Risk is concentrated on the supplied assets.",
        executive_summary: "Review the highest-risk asset first.",
        technical_summary: "Technical summary from the selected scan.",
        key_risk_areas: [],
        priority_actions: [],
        supporting_evidence: ["risk_asset:0"],
      },
      insights: [],
    });
    render(<AiAnalysisPage />);
    const analyse = await screen.findByRole("button", { name: "Analyse" });
    await waitFor(() => expect(analyse).toBeEnabled());
    fireEvent.click(analyse);
    await waitFor(() =>
      expect(analyzeAiScan).toHaveBeenCalledWith("token", "scan-1")
    );
    expect(
      await screen.findByText("Technical summary from the selected scan.")
    ).toBeInTheDocument();
  });
});
