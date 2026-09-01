import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import ScansPage from "@/app/scans/page";
import { deleteSchedule, listScans, listSchedules, updateSchedule } from "@/lib/api";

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
});
