import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import ScansPage from "@/app/scans/page";
import {
  cancelScan,
  deleteSchedule,
  listScans,
  listSchedules,
  updateSchedule,
} from "@/lib/api";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/scans",
}));

vi.mock("@/components/NotificationBell", () => ({
  NotificationBell: () => null,
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    getStoredToken: () => "token",
    listScans: vi.fn(),
    listSchedules: vi.fn(),
    deleteSchedule: vi.fn(),
    updateSchedule: vi.fn(),
    createScan: vi.fn(),
    createSchedule: vi.fn(),
    cancelScan: vi.fn(),
  };
});

const mistypedSchedule = {
  id: "sched-1",
  name: "weekly-perimeter",
  cron_expression: "every:1:days",
  target: "exmaple.com",
  enabled: true,
  next_run_at: "2026-09-02T00:00:00Z",
  metadata: { kind: "interval", interval_value: 1, interval_unit: "days" },
};

describe("Scans page schedules", () => {
  it("shows stage, heartbeat, failures, schedule timing, and output links", async () => {
    vi.mocked(listScans).mockResolvedValue([
      {
        id: "scan-running",
        name: "live-perimeter",
        target: "example.com",
        status: "running",
        current_stage: "enumeration",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
        metadata: { source: "scheduler" },
      },
      {
        id: "scan-failed",
        name: "failed-perimeter",
        target: "failed.example.com",
        status: "failed",
        current_stage: "vulnerability",
        created_at: "2026-09-01T00:00:00Z",
        completed_at: "2026-09-01T00:02:00Z",
        error_message: "Pipeline failed: no vulnerability results produced",
      },
    ]);
    vi.mocked(listSchedules).mockResolvedValue([
      {
        ...mistypedSchedule,
        name: "next-perimeter",
        next_run_at: "2026-10-02T00:00:00Z",
        last_run_at: "2026-10-01T00:00:00Z",
      },
    ]);

    render(<ScansPage />);

    expect(await screen.findByText("Infrastructure")).toBeInTheDocument();
    expect(screen.getByText("Scheduled")).toBeInTheDocument();
    expect(
      screen.getByText("Pipeline failed: no vulnerability results produced")
    ).toBeInTheDocument();
    expect(screen.getByText("Active now").nextElementSibling).toHaveTextContent("1");
    expect(screen.getByText("Failed").nextElementSibling).toHaveTextContent("1");
    expect(screen.getByText(/Last:/)).toBeInTheDocument();
    expect(screen.getByText(/Next:/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "View output" })).toHaveAttribute(
      "href",
      "/discovery?target=failed.example.com"
    );
  });

  it("removes a recurring schedule after confirmation", async () => {
    vi.mocked(listScans).mockResolvedValue([]);
    vi.mocked(listSchedules).mockResolvedValue([mistypedSchedule]);
    vi.mocked(deleteSchedule).mockImplementation(async () => {
      vi.mocked(listSchedules).mockResolvedValue([]);
    });

    render(<ScansPage />);

    expect(await screen.findByText("exmaple.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(
      await screen.findByRole("heading", { name: "Remove this schedule?" })
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Remove schedule" }));

    await waitFor(() => {
      expect(deleteSchedule).toHaveBeenCalledWith("token", "sched-1");
    });
    expect(
      await screen.findByText("Removed schedule for exmaple.com.")
    ).toBeInTheDocument();
  });

  it("lets you fix a mistyped target", async () => {
    vi.mocked(listScans).mockResolvedValue([]);
    vi.mocked(listSchedules).mockResolvedValue([mistypedSchedule]);
    vi.mocked(updateSchedule).mockResolvedValue({
      ...mistypedSchedule,
      target: "example.com",
    });

    render(<ScansPage />);

    fireEvent.click(await screen.findByRole("button", { name: "Edit target" }));
    fireEvent.change(screen.getByDisplayValue("exmaple.com"), {
      target: { value: "example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save target" }));

    await waitFor(() => {
      expect(updateSchedule).toHaveBeenCalledWith("token", "sched-1", {
        name: "weekly-perimeter",
        target: "example.com",
      });
    });
  });

  it("cancels a running scan", async () => {
    vi.mocked(listScans).mockResolvedValue([
      {
        id: "scan-1",
        name: "stuck-job",
        target: "example.com",
        status: "running",
        created_at: "2026-09-01T00:00:00Z",
      },
    ]);
    vi.mocked(listSchedules).mockResolvedValue([]);
    vi.mocked(cancelScan).mockResolvedValue({
      id: "scan-1",
      name: "stuck-job",
      target: "example.com",
      status: "cancelled",
    });

    render(<ScansPage />);

    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));

    await waitFor(() => {
      expect(cancelScan).toHaveBeenCalledWith("token", "scan-1");
    });
  });
});
