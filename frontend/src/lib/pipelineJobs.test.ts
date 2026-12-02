import { describe, expect, it } from "vitest";
import {
  latestCompletedJob,
  latestMatchingJob,
  sameScanTarget,
} from "./pipelineJobs";

describe("pipelineJobs", () => {
  it("matches apex and subdomain targets", () => {
    expect(sameScanTarget("www.Example.com.", "example.com")).toBe(true);
    expect(sameScanTarget("evil.com", "example.com")).toBe(false);
  });

  it("matches a URL scan target to its hostname", () => {
    expect(sameScanTarget("https://vulnweb.com", "vulnweb.com")).toBe(true);
    expect(sameScanTarget("https://vulnweb.com", "unosecur.com")).toBe(false);
  });

  it("returns the newest matching job with a result", () => {
    const picked = latestMatchingJob(
      [
        {
          id: "old",
          target_value: "example.com",
          created_at: "2026-01-01T00:00:00Z",
          result: { assets: [1] },
        },
        {
          id: "new",
          target_value: "www.example.com",
          created_at: "2026-08-01T00:00:00Z",
          result: { assets: [2] },
        },
        {
          id: "other",
          target_value: "other.com",
          created_at: "2026-09-01T00:00:00Z",
          result: { assets: [3] },
        },
      ],
      "example.com",
      (item) => item.target_value,
      (item) => Boolean(item.result)
    );
    expect(picked?.id).toBe("new");
  });

  it("picks the newest completed job", () => {
    const picked = latestCompletedJob([
      { id: "a", status: "failed", created_at: "2026-09-01T00:00:00Z" },
      { id: "b", status: "completed", created_at: "2026-08-01T00:00:00Z" },
      { id: "c", status: "partial", created_at: "2026-08-15T00:00:00Z" },
    ]);
    expect(picked?.id).toBe("c");
  });
});
