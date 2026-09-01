import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import SecurityCopilotPage from "@/app/security-copilot/page";
import {
  getCopilotSuggestions,
  querySecurityCopilot,
  type CopilotQueryResult,
} from "@/lib/api";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/security-copilot",
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    getStoredToken: () => "token",
    getCopilotSuggestions: vi.fn(),
    querySecurityCopilot: vi.fn(),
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
    listVulnerabilityFindings: vi.fn().mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    }),
  };
});

const response: CopilotQueryResult = {
  conversation: {
    conversation_id: "conversation-1",
    status: "active",
    created_at: "2026-08-21T00:00:00Z",
    updated_at: "2026-08-21T00:00:00Z",
  },
  turn: {
    turn_id: "turn-1",
    conversation_id: "conversation-1",
    sequence: 1,
    user_question: "What are my biggest risks?",
    plan: { intent: "general_security_summary", filters: {} },
    retrieval_fingerprint: "a".repeat(64),
    answer: {
      answer: "The supplied scan contains concentrated risk.",
      answer_type: "summary",
      key_points: [],
      evidence_references: ["scan:one"],
      confidence: 0.8,
      limitations: [],
      requires_validation: true,
    },
    evidence_references: ["scan:one"],
    provider: "local",
    model: "test-model",
    prompt_version: "1.0.0",
    schema_version: "1.0.0",
    context_version: "1.0.0",
    status: "available",
    created_at: "2026-08-21T00:00:00Z",
  },
  evidence: [
    {
      evidence_id: "scan:one",
      evidence_type: "scan",
      title: "Existing scan",
      facts: { finding_count: 2 },
      scan_id: "scan-1",
    },
  ],
};

describe("Security Copilot page", () => {
  it("uses suggestions and renders a real API answer", async () => {
    vi.mocked(getCopilotSuggestions).mockResolvedValue([
      {
        question: "What are my biggest risks?",
        intent_hint: "general_security_summary",
      },
    ]);
    vi.mocked(querySecurityCopilot).mockResolvedValue(response);
    render(<SecurityCopilotPage />);

    const scanSelect = await screen.findByLabelText("Scan");
    await waitFor(() =>
      expect(scanSelect.querySelector('option[value="scan-1"]')).not.toBeNull()
    );
    fireEvent.change(scanSelect, { target: { value: "scan-1" } });
    fireEvent.click(
      screen.getByRole("button", { name: "What are my biggest risks?" })
    );

    await waitFor(() =>
      expect(querySecurityCopilot).toHaveBeenCalledWith(
        "token",
        expect.objectContaining({
          question: "What are my biggest risks?",
          scan_id: "scan-1",
        })
      )
    );
    expect(await screen.findByText(response.turn.answer.answer)).toBeInTheDocument();
  });
});
