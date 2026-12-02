import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import DiscoveryPage from "@/app/discovery/page";
import {
  listClassificationJobs,
  listDiscoveryJobs,
  listInfrastructureJobs,
  listIntelligenceJobs,
  listVulnerabilityScans,
  listWebEnumJobs,
} from "@/lib/api";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/discovery",
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    getStoredToken: () => "token",
    listDiscoveryJobs: vi.fn(),
    listIntelligenceJobs: vi.fn(),
    listClassificationJobs: vi.fn(),
    listInfrastructureJobs: vi.fn(),
    listVulnerabilityScans: vi.fn(),
    listWebEnumJobs: vi.fn(),
    getVulnerabilityScanAssets: vi.fn().mockResolvedValue({
      scan_id: "vuln-1",
      assets: [],
    }),
    getVulnerabilityScanResults: vi.fn().mockResolvedValue({
      scan_id: "vuln-1",
      status: "completed",
      findings: [],
      coverage: {},
      statistics: [],
    }),
    getVulnerabilityAttackSurface: vi.fn().mockRejectedValue(new Error("not ready")),
  };
});

describe("Asset Scan page", () => {
  it("restores infrastructure and classified assets from stored jobs", async () => {
    vi.mocked(listDiscoveryJobs).mockResolvedValue([
      {
        id: "disco-1",
        target_value: "example.com",
        target_kind: "domain",
        status: "completed",
        created_at: "2026-08-01T00:00:00Z",
        result: { subdomains: ["www.example.com"] },
      },
    ]);
    vi.mocked(listIntelligenceJobs).mockResolvedValue([]);
    vi.mocked(listClassificationJobs).mockResolvedValue([
      {
        id: "class-1",
        target_value: "example.com",
        target_kind: "domain",
        status: "completed",
        created_at: "2026-08-01T00:01:00Z",
        result: {
          summary: { total_assets: 1, live_assets: 1 },
          assets: [
            {
              hostname: "www.example.com",
              fqdn: "www.example.com",
              asset_state: "Live",
              exposure: "External",
              ip: ["203.0.113.10"],
            },
          ],
        },
      },
    ]);
    vi.mocked(listInfrastructureJobs).mockResolvedValue([
      {
        id: "infra-1",
        target_value: "example.com",
        target_kind: "domain",
        status: "completed",
        created_at: "2026-08-01T00:02:00Z",
        result: {
          summary: { assets_scanned: 1, total_open_ports: 1, screenshots: 0 },
          assets: [
            {
              asset_id: "a1",
              hostname: "www.example.com",
              ip: ["203.0.113.10"],
              ports: [
                { port: 443, protocol: "tcp", state: "open", service: "https" },
              ],
              http: { status: 200, https: true, url: "https://www.example.com" },
              technologies: [{ name: "nginx" }],
            },
          ],
        },
      },
    ]);
    vi.mocked(listVulnerabilityScans).mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });
    vi.mocked(listWebEnumJobs).mockResolvedValue([]);

    render(<DiscoveryPage />);

    await waitFor(() => {
      expect(screen.getByText("Infrastructure assets")).toBeInTheDocument();
    });
    expect(screen.getByText("Classified assets")).toBeInTheDocument();
    expect(screen.getAllByText("www.example.com").length).toBeGreaterThan(0);

    fireEvent.click(screen.getAllByRole("button", { name: "View" })[0]);
    await waitFor(() => {
      expect(screen.getByText(/Asset · www.example.com/)).toBeInTheDocument();
    });
    expect(screen.getAllByText("nginx").length).toBeGreaterThan(0);
  });

  it("filters classified assets from a single dropdown", async () => {
    vi.mocked(listDiscoveryJobs).mockResolvedValue([
      {
        id: "disco-2",
        target_value: "example.com",
        target_kind: "domain",
        status: "completed",
        created_at: "2026-08-01T00:00:00Z",
        result: { subdomains: ["www.example.com", "vpn.example.com"] },
      },
    ]);
    vi.mocked(listIntelligenceJobs).mockResolvedValue([]);
    vi.mocked(listClassificationJobs).mockResolvedValue([
      {
        id: "class-1",
        target_value: "example.com",
        target_kind: "domain",
        status: "completed",
        created_at: "2026-08-01T00:01:00Z",
        result: {
          summary: { total_assets: 2, live_assets: 1, external_assets: 1, internal_assets: 1 },
          assets: [
            {
              hostname: "www.example.com",
              fqdn: "www.example.com",
              asset_state: "Live",
              exposure: "External",
              ip: ["203.0.113.10"],
            },
            {
              hostname: "vpn.example.com",
              fqdn: "vpn.example.com",
              asset_state: "Dead",
              exposure: "Internal",
              ip: ["10.0.0.5"],
            },
          ],
        },
      },
    ]);
    vi.mocked(listInfrastructureJobs).mockResolvedValue([]);
    vi.mocked(listVulnerabilityScans).mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });
    vi.mocked(listWebEnumJobs).mockResolvedValue([]);

    render(<DiscoveryPage />);

    const select = await screen.findByLabelText("Show");
    const classified = () =>
      screen.getByRole("heading", { name: "Classified assets" }).closest("section")!;

    expect(select.tagName).toBe("SELECT");
    expect(screen.queryByRole("tablist", { name: "Asset filters" })).not.toBeInTheDocument();
    expect(within(classified()).getAllByText("www.example.com").length).toBeGreaterThan(0);
    expect(within(classified()).getAllByText("vpn.example.com").length).toBeGreaterThan(0);

    fireEvent.change(select, { target: { value: "internal" } });
    expect(within(classified()).queryByText("www.example.com")).not.toBeInTheDocument();
    expect(within(classified()).getByText("vpn.example.com")).toBeInTheDocument();

    fireEvent.change(select, { target: { value: "external" } });
    expect(within(classified()).getByText("www.example.com")).toBeInTheDocument();
    expect(within(classified()).queryByText("vpn.example.com")).not.toBeInTheDocument();

    fireEvent.change(select, { target: { value: "live" } });
    expect(within(classified()).getByText("www.example.com")).toBeInTheDocument();
    expect(within(classified()).queryByText("vpn.example.com")).not.toBeInTheDocument();
  });
});
