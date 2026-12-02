import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AttackSurfacePanel } from "@/components/AttackSurfacePanel";
import {
  getStoredToken,
  getVulnerabilityAttackSurface,
  type AttackSurfaceAnalysis,
} from "@/lib/api";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    getStoredToken: vi.fn(),
    getVulnerabilityAttackSurface: vi.fn(),
  };
});

const analysis: AttackSurfaceAnalysis = {
  schema_version: "1.0.0",
  method: "deterministic",
  generated_at: "2026-11-16T00:00:00Z",
  summary: {
    assets: 1,
    exposed_services: 2,
    web_entry_points: 1,
    remote_admin_exposures: 1,
    database_exposures: 0,
    container_mgmt_exposures: 0,
    cleartext_services: 1,
    kev_findings: 1,
    version_inferred_kev: 1,
    secret_findings: 0,
    attack_paths: 1,
    critical_paths: 1,
    overall_exposure_score: 58,
    overall_exposure_level: "medium",
  },
  assets: [
    {
      asset_id: "asset-1",
      label: "lab.local",
      ips: ["127.0.0.1"],
      exposure_score: 58,
      exposure_level: "medium",
      score_factors: ["1 KEV finding (+25)"],
      services: [
        {
          port: 8080,
          protocol: "tcp",
          service: "http",
          product_version: "Apache httpd 2.4.49",
          exposure_class: "web",
          cleartext: true,
        },
      ],
      technologies: ["Apache httpd 2.4.49"],
      web_entry_points: 1,
      api_endpoints: 0,
      finding_counts: { critical: 1 },
      kev_findings: 1,
      version_inferred_findings: 1,
      secret_findings: 0,
      max_risk_score: 92,
      top_finding_ids: ["finding-1"],
    },
  ],
  attack_paths: [
    {
      path_id: "path-1",
      rule: "kev_exploit",
      title: "Known-exploited CVE-2021-41773 on lab.local",
      severity: "critical",
      likelihood: "medium",
      rationale: "CISA KEV lists this CVE as exploited in the wild.",
      asset_ids: ["asset-1"],
      finding_ids: ["finding-1"],
      scanner_verified: false,
      steps: [
        {
          order: 1,
          tactic: "Initial Access",
          technique_id: "T1190",
          technique_name: "Exploit Public-Facing Application",
          description: "Exploit path traversal in Apache httpd 2.4.49.",
          asset_id: "asset-1",
          finding_ids: ["finding-1"],
          evidence: ["Server: Apache/2.4.49 (Unix)"],
        },
      ],
    },
  ],
  priorities: [
    {
      rank: 1,
      action: "Patch CVE-2021-41773 on lab.local",
      reason: "Listed in CISA KEV.",
      asset_ids: ["asset-1"],
      finding_ids: ["finding-1"],
      path_ids: ["path-1"],
    },
  ],
  limitations: ["Version matches are not exploit-verified."],
};

describe("AttackSurfacePanel", () => {
  beforeEach(() => {
    vi.mocked(getStoredToken).mockReset();
    vi.mocked(getVulnerabilityAttackSurface).mockReset();
  });

  it("renders the stored analysis and links path steps to findings", () => {
    const onSelect = vi.fn();
    render(
      <AttackSurfacePanel
        scanId="scan-1"
        status="completed"
        inline={analysis}
        findingTitle={(id) => (id === "finding-1" ? "Apache 2.4.49 traversal" : undefined)}
        onSelectFinding={onSelect}
      />
    );

    expect(screen.getByText("Patch CVE-2021-41773 on lab.local")).toBeInTheDocument();
    expect(screen.getByText(/Known-exploited CVE-2021-41773/)).toBeInTheDocument();
    expect(screen.getByText(/version match only/)).toBeInTheDocument();
    expect(screen.getByText("T1190")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apache 2.4.49 traversal" }));
    expect(onSelect).toHaveBeenCalledWith("finding-1");
    expect(getVulnerabilityAttackSurface).not.toHaveBeenCalled();
  });

  it("fetches the analysis when the scan result does not carry one", async () => {
    vi.mocked(getStoredToken).mockReturnValue("token");
    vi.mocked(getVulnerabilityAttackSurface).mockResolvedValue(analysis);
    render(
      <AttackSurfacePanel scanId="scan-1" status="completed" findingTitle={() => undefined} />
    );

    await waitFor(() =>
      expect(screen.getByText("Patch CVE-2021-41773 on lab.local")).toBeInTheDocument()
    );
    expect(getVulnerabilityAttackSurface).toHaveBeenCalledWith("token", "scan-1");
  });

  it("stays hidden while the scan is still running", () => {
    const { container } = render(
      <AttackSurfacePanel scanId="scan-1" status="running" findingTitle={() => undefined} />
    );
    expect(container).toBeEmptyDOMElement();
    expect(getVulnerabilityAttackSurface).not.toHaveBeenCalled();
  });
});
