"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { fetchOverview, type OverviewResponse } from "@/lib/api";

const TOKEN_KEY = "sentinel_access_token";

function num(v: unknown): number {
  return typeof v === "number" ? v : 0;
}

export default function DashboardPage() {
  const router = useRouter();
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const token =
      typeof window !== "undefined"
        ? window.localStorage.getItem(TOKEN_KEY)
        : null;
    if (!token) {
      router.replace("/");
      return;
    }

    let cancelled = false;
    (async () => {
      try {
        const data = await fetchOverview(token);
        if (!cancelled) setOverview(data);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [router]);

  function logout() {
    if (typeof window !== "undefined") {
      window.localStorage.removeItem(TOKEN_KEY);
    }
    router.push("/");
  }

  const cards = [
    { label: "Total scans", value: num(overview?.total_scans) },
    { label: "Queued", value: num(overview?.queued) },
    { label: "Running", value: num(overview?.running) },
    { label: "Completed", value: num(overview?.completed) },
    { label: "Failed", value: num(overview?.failed) },
    { label: "Cancelled", value: num(overview?.cancelled) },
    { label: "Open findings", value: num(overview?.open_findings) },
    { label: "Risk score", value: num(overview?.risk_score) },
  ];

  return (
    <main className="shell">
      <header className="header">
        <div className="brand">
          Sentinel <span>Core</span>
        </div>
        <button type="button" className="btn-ghost" onClick={logout}>
          Sign out
        </button>
      </header>

      <h1 style={{ marginTop: 0, fontFamily: "var(--font-display)" }}>
        Overview
      </h1>
      <p className="muted" style={{ marginTop: "-0.5rem", marginBottom: "1.5rem" }}>
        Platform posture across scans, assets, and findings.
      </p>

      {loading ? <p className="loading">Loading overview…</p> : null}
      {error ? <p className="error">{error}</p> : null}

      {!loading && !error ? (
        <div className="grid">
          {cards.map((c) => (
            <div key={c.label} className="stat-card">
              <div className="label">{c.label}</div>
              <div className="value">{c.value}</div>
            </div>
          ))}
        </div>
      ) : null}
    </main>
  );
}
