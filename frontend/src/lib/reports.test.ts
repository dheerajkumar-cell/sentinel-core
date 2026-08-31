import { describe, expect, it } from "vitest";
import { webEnumToCsv } from "@/lib/reports";

describe("webEnumToCsv", () => {
  it("includes API endpoint summary and rows", () => {
    const csv = webEnumToCsv({
      target: "example.com",
      generatedAt: "2026-08-31T00:00:00.000Z",
      jobId: "job-1",
      status: "completed",
      liveUrls: [],
      paths: [],
      apiEndpoints: [
        {
          method: "GET",
          url: "https://example.com/users",
          host: "example.com",
          path: "/users",
          status_code: 200,
          source: "openapi",
          spec_url: "https://example.com/openapi.json",
        },
      ],
      pluginsRun: ["openapi"],
      pluginsSkipped: ["katana"],
    });

    expect(csv).toContain("API endpoints,1");
    expect(csv).toContain("ApiEndpoint");
    expect(csv).toContain("GET");
    expect(csv).toContain("https://example.com/users");
    expect(csv).toContain("openapi");
  });
});
