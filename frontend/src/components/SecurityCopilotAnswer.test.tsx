import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SecurityCopilotAnswer } from "@/components/SecurityCopilotAnswer";
import type { CopilotEvidence, CopilotTurn } from "@/lib/api";

const turn: CopilotTurn = {
  turn_id: "turn-1",
  conversation_id: "conversation-1",
  sequence: 1,
  user_question: "What are my biggest risks?",
  plan: { intent: "general_security_summary", filters: {} },
  retrieval_fingerprint: "a".repeat(64),
  answer: {
    answer: "Risk is concentrated in the supplied finding.",
    answer_type: "summary",
    key_points: ["Review the high-risk finding."],
    evidence_references: ["finding:finding-1"],
    confidence: 0.82,
    limitations: ["Only the selected scan was evaluated."],
    requires_validation: true,
  },
  evidence_references: ["finding:finding-1"],
  provider: "local",
  model: "gemma3:4b",
  prompt_version: "1.0.0",
  schema_version: "1.0.0",
  context_version: "1.0.0",
  status: "partial",
  created_at: "2026-08-21T00:00:00Z",
};

const evidence: CopilotEvidence[] = [
  {
    evidence_id: "finding:finding-1",
    evidence_type: "finding",
    title: "Existing finding",
    facts: { risk_score: 80 },
    finding_id: "finding-1",
    scan_id: "scan-1",
  },
];

describe("SecurityCopilotAnswer", () => {
  it("renders answer, confidence, limitations, and linked evidence", () => {
    render(<SecurityCopilotAnswer turn={turn} evidence={evidence} />);
    expect(screen.getByText(turn.answer.answer)).toBeInTheDocument();
    expect(screen.getByText("High (82%)")).toBeInTheDocument();
    expect(screen.getByText(turn.answer.limitations[0])).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Existing finding" })).toHaveAttribute(
      "href",
      "/ai-analysis?finding=finding-1"
    );
  });
});
