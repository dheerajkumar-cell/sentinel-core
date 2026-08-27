import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AiAnalysisDetail } from "@/components/AiAnalysisDetail";
import type { AiAnalysisDetailResponse } from "@/lib/api";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, submitAiAnalysisFeedback: vi.fn() };
});

const baseDetail: AiAnalysisDetailResponse = {
  finding: {
    finding_id: "finding-1",
    asset_id: "asset-1",
    asset: "app.example.com",
    scanner: "nuclei",
    category: "web",
    title: "Existing vulnerability",
    description: "Original scanner description",
    severity: "high",
    cve: "CVE-2021-44228",
    cwe: "CWE-502",
    affected_port: 443,
    evidence: "Original scanner evidence",
    confidence: 0.8,
    discovered_at: "2026-08-20T00:00:00Z",
    threat_intelligence: {
      status: "attached",
      cisa_kev: { known_exploited: true },
      epss: { probability: 0.97 },
    },
    risk: {
      status: "scored",
      risk_score: 82,
      priority: "critical",
      confidence: 0.9,
      scoring_version: "1.0.0",
      score_breakdown: {
        severity_contribution: 32,
        epss_contribution: 19,
        kev_contribution: 25,
      },
    },
  },
  analysis: {
    analysis_id: "analysis-1",
    finding_id: "finding-1",
    classification: "likely_valid",
    confidence: 0.88,
    reason_codes: ["cve_present"],
    explanation: "Existing evidence supports the finding.",
    supporting_evidence: ["finding:evidence"],
    requires_human_review: false,
    detailed_assessment: {
      executive_summary: "The scanner evidence supports prompt analyst review.",
      evidence_analysis: [
        {
          evidence_id: "finding:evidence",
          impact: "supports",
          interpretation: "The endpoint produced a matching scanner result.",
        },
      ],
      risk_interpretation: "The existing risk score indicates high priority.",
      uncertainties: ["Manual verification has not been recorded."],
      analyst_next_steps: ["Review the registered endpoint evidence."],
      remediation_guidance: ["Apply the approved component remediation."],
    },
    provider: "local",
    model: "gemma3:4b",
    analysis_type: "finding_analysis",
    schema_version: "2.0.0",
    context_version: "1.0.0",
    prompt_schema_version: "1.0.0",
    created_at: "2026-08-20T00:01:00Z",
    status: "completed",
  },
  feedback: [],
};

describe("AiAnalysisDetail", () => {
  it("separates original data from valid generated analysis", () => {
    render(
      <AiAnalysisDetail
        token="token"
        detail={baseDetail}
        onClose={vi.fn()}
        onFeedback={vi.fn()}
      />
    );
    expect(screen.getByText("Original Finding Data")).toBeInTheDocument();
    expect(screen.getByText("AI Generated Analysis")).toBeInTheDocument();
    expect(screen.getByText("Original scanner evidence", { exact: false })).toBeInTheDocument();
    expect(screen.getByText("Likely valid")).toBeInTheDocument();
    expect(
      screen.getByText("The scanner evidence supports prompt analyst review.")
    ).toBeInTheDocument();
    expect(screen.getByText("gemma3:4b", { exact: false })).toBeInTheDocument();
    expect(screen.getByText("Evidence reasoning")).toBeInTheDocument();
    expect(screen.getByText("Known uncertainty")).toBeInTheDocument();
    expect(screen.getByText("Analyst next steps")).toBeInTheDocument();
    expect(screen.getByText("Remediation guidance")).toBeInTheDocument();
  });

  it("renders unavailable analysis with missing optional fields", () => {
    const detail: AiAnalysisDetailResponse = {
      ...baseDetail,
      finding: {
        ...baseDetail.finding,
        cve: null,
        cwe: null,
        threat_intelligence: null,
        risk: null,
      },
      analysis: {
        ...baseDetail.analysis,
        classification: null,
        confidence: null,
        reason_codes: [],
        explanation: null,
        supporting_evidence: [],
        status: "unavailable",
        failure_reason: "model_unavailable",
      },
    };
    render(
      <AiAnalysisDetail
        token="token"
        detail={detail}
        onClose={vi.fn()}
        onFeedback={vi.fn()}
      />
    );
    expect(screen.getByText(/AI analysis unavailable/)).toBeInTheDocument();
    expect(screen.getByText(/original finding remains unchanged/i)).toBeInTheDocument();
  });

  it("renders structured finding analyst output", () => {
    const detail: AiAnalysisDetailResponse = {
      ...baseDetail,
      analysis: {
        ...baseDetail.analysis,
        status: "available",
        finding_analysis: {
          status: "available",
          summary: "Existing evidence supports analyst validation.",
          classification: "needs_review",
          confidence: 0.72,
          reason_codes: ["scanner_evidence_present"],
          evidence_analysis: {
            supporting_signals: [
              {
                summary: "Scanner evidence is present.",
                evidence_references: ["finding:evidence"],
              },
            ],
            missing_or_weak_signals: [
              {
                summary: "Manual validation is not recorded.",
                evidence_references: ["finding:evidence"],
              },
            ],
          },
          environment_context: "The supplied asset exposes an HTTPS service.",
          risk_explanation: {
            summary: "The deterministic risk score is high.",
            factors: [],
          },
          verification_steps: ["Review the registered scanner evidence."],
          potential_impact: {
            assessment: "Impact requires validation.",
            certainty: "requires_validation",
          },
          remediation: {
            summary: "Confirm the affected component before remediation.",
            steps: ["Follow the approved remediation process."],
            evidence_based: true,
          },
          supporting_evidence: ["finding:evidence"],
          requires_human_review: true,
        },
      },
    };
    render(
      <AiAnalysisDetail
        token="token"
        detail={detail}
        onClose={vi.fn()}
        onFeedback={vi.fn()}
      />
    );
    expect(screen.getByText("Supporting signals")).toBeInTheDocument();
    expect(screen.getByText("Missing or weak signals")).toBeInTheDocument();
    expect(screen.getByText("Analyst verification steps")).toBeInTheDocument();
    expect(screen.getByText("Potential impact")).toBeInTheDocument();
  });
});
