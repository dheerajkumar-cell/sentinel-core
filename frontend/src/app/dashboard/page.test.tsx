import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import DashboardPage from "@/app/dashboard/page";
import { latestScanForOverview } from "@/lib/overviewScans";
import {
  fetchActivity,
  fetchFindingsBreakdown,
  fetchOverview,
  listVulnerabilityFindings,
  listVulnerabilityScans,
} from "@/lib/api";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/dashboard",
}));

vi.mock("@/components/NotificationBell", () => ({
  NotificationBell: () => null,
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    getStoredToken: () => "token",
    fetchOverview: vi.fn(),
    fetchFindingsBreakdown: vi.fn(),
    fetchActivity: vi.fn(),
    listVulnerabilityScans: vi.fn(),
    listVulnerabilityFindings: vi.fn(),
  };
});

describe("latestScanForOverview", () => {
  it("prefers the newest scan that reported coverage", () => {
    const picked = latestScanForOverview([
      {
        scan_id: "vulnweb",
        status: "completed",
        progress: 1,
        target: "https://vulnweb.com",
        result: {
          coverage: {
            network: "completed",
            web: "completed",
            tls: "completed",
            api: "not_scanned",
            authenticated: "not_configured",
            skipped_unauthorized: [],
          },
        },
      },
      {
        scan_id: "unosecur",
        status: "completed",
        progress: 1,
        target: "https://unosecur.com",
        result: {
          coverage: {
            network: "completed",
            web: "completed",
            tls: "completed",
            api: "not_scanned",
            authenticated: "not_configured",
            skipped_unauthorized: [],
          },
        },
      },
    ]);
    expect(picked?.scan_id).toBe("vulnweb");
  });
});

describe("Overview page", () => {
  it("loads findings for the latest scan, not every historical target", async () => {
    vi.mocked(fetchOverview).mockResolvedValue({
      total_scans: 2,
      queued: 0,
      running: 0,
      completed: 2,
      failed: 0,
      cancelled: 0,
      open_findings: 0,
      risk_score: 0,
    });
    vi.mocked(fetchFindingsBreakdown).mockResolvedValue({
      by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      by_status: { open: 0, acknowledged: 0, resolved: 0 },
    });
    vi.mocked(fetchActivity).mockResolvedValue({ items: [], count: 0 });
    vi.mocked(listVulnerabilityScans).mockResolvedValue({
      items: [
        {
          scan_id: "vulnweb",
          status: "completed",
          progress: 1,
          target: "https://vulnweb.com",
          result: {
            coverage: {
              network: "completed",
              web: "completed",
              tls: "completed",
              api: "not_scanned",
              authenticated: "not_configured",
              skipped_unauthorized: [],
            },
            findings: [{ title: "Nikto finding" }],
          },
        },
        {
          scan_id: "unosecur",
          status: "completed",
          progress: 1,
          target: "https://unosecur.com",
          result: {
            coverage: {
              network: "completed",
              web: "completed",
              tls: "completed",
              api: "not_scanned",
              authenticated: "not_configured",
              skipped_unauthorized: [],
            },
          },
        },
      ],
      total: 2,
      limit: 12,
      offset: 0,
    });
    vi.mocked(listVulnerabilityFindings).mockResolvedValue({
      items: [
        {
          finding_id: "f1",
          asset_id: "a1",
          asset: "https://vulnweb.com",
          scanner: "nikto",
          category: "web",
          title: "Nikto finding",
          description: "",
          severity: "info",
          evidence: "Nikto finding",
          confidence: 0.5,
          discovered_at: "2026-09-10T06:17:07Z",
        },
      ],
      total: 1,
      limit: 200,
      offset: 0,
    });

    render(<DashboardPage />);

    await waitFor(() => {
      expect(listVulnerabilityFindings).toHaveBeenCalledWith("token", {
        scan_id: "vulnweb",
        limit: 200,
      });
    });
    expect(screen.getAllByText(/https:\/\/vulnweb.com/).length).toBeGreaterThan(0);
  });
});
