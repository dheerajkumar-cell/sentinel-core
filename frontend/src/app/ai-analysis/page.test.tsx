import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import AiAnalysisPage from "@/app/ai-analysis/page";
import { listAiAnalyses, listAiInsights } from "@/lib/api";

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
    listVulnerabilityScans: vi.fn().mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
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
    await waitFor(() => expect(listAiAnalyses).toHaveBeenCalled());
    expect(screen.getByText("Total analyzed")).toBeInTheDocument();
    expect(screen.getByText("High-importance insights")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Finding Analysis" }));
    expect(
      await screen.findByText(/No AI analyses match/)
    ).toBeInTheDocument();
  });
});
