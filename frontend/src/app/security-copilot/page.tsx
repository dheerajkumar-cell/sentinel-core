"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AppHeader } from "@/components/AppHeader";
import { SecurityCopilotAnswer } from "@/components/SecurityCopilotAnswer";
import {
  getCopilotSuggestions,
  getStoredToken,
  listVulnerabilityFindings,
  listVulnerabilityScans,
  querySecurityCopilot,
  type CopilotIntent,
  type CopilotQueryResult,
  type VulnFinding,
  type VulnScanStatus,
} from "@/lib/api";
import { scanOptionLabel } from "@/lib/labels";

export default function SecurityCopilotPage() {
  const router = useRouter();
  const [question, setQuestion] = useState("");
  const [scanId, setScanId] = useState("");
  const [baselineScanId, setBaselineScanId] = useState("");
  const [findingId, setFindingId] = useState("");
  const [conversationId, setConversationId] = useState<string | undefined>();
  const [scans, setScans] = useState<VulnScanStatus[]>([]);
  const [findings, setFindings] = useState<VulnFinding[]>([]);
  const [suggestions, setSuggestions] = useState<
    Array<{ question: string; intent_hint: CopilotIntent }>
  >([]);
  const [results, setResults] = useState<CopilotQueryResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      router.replace("/");
      return;
    }
    const params = new URLSearchParams(window.location.search);
    const initialScan = params.get("scan") || "";
    const initialFinding = params.get("finding") || "";
    const initialQuestion = params.get("q") || "";
    setScanId(initialScan);
    setFindingId(initialFinding);
    if (initialQuestion) setQuestion(initialQuestion);
    void getCopilotSuggestions(token)
      .then(setSuggestions)
      .catch(() => setSuggestions([]));
    void listVulnerabilityScans(token, { status: "completed", limit: 50 })
      .then((response) => {
        setScans(response.items);
        if (!initialScan && response.items.length === 1) {
          setScanId(response.items[0].scan_id);
        }
      })
      .catch(() => setScans([]));
  }, [router]);

  useEffect(() => {
    const token = getStoredToken();
    if (!token || !scanId) {
      setFindings([]);
      return;
    }
    void listVulnerabilityFindings(token, { scan_id: scanId, limit: 50 })
      .then((response) => setFindings(response.items))
      .catch(() => setFindings([]));
  }, [scanId]);

  async function ask(nextQuestion: string) {
    const token = getStoredToken();
    if (!token) {
      router.replace("/");
      return;
    }
    const trimmed = nextQuestion.trim();
    if (!trimmed) return;
    if (!scanId.trim()) {
      setError("Select a named scan before asking Copilot.");
      return;
    }
    setQuestion(trimmed);
    setLoading(true);
    setError(null);
    try {
      const response = await querySecurityCopilot(token, {
        question: trimmed,
        conversation_id: conversationId,
        scan_id: scanId.trim() || undefined,
        baseline_scan_id: baselineScanId.trim() || undefined,
        finding_id: findingId.trim() || undefined,
      });
      setResults((current) => [...current, response]);
      setConversationId(response.conversation.conversation_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Copilot query failed");
    } finally {
      setLoading(false);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    await ask(question);
  }

  return (
    <main className="shell">
      <AppHeader />
      <div className="page-heading">
        <div>
          <h1>Security Copilot</h1>
          <p className="muted">
            Ask questions about one named scan. Answers stay grounded in that
            scan&apos;s findings, assets, threat intelligence, and AI results.
          </p>
        </div>
      </div>

      <div className="copilot-workspace">
      <section className="card copilot-query-card">
        <form onSubmit={submit}>
          <label>
            Scan
            <select
              value={scanId}
              onChange={(event) => {
                setScanId(event.target.value);
                const params = new URLSearchParams(window.location.search);
                if (event.target.value) params.set("scan", event.target.value);
                else params.delete("scan");
                const query = params.toString();
                window.history.replaceState(
                  null,
                  "",
                  query ? `/security-copilot?${query}` : "/security-copilot"
                );
              }}
              required
            >
              <option value="">Select a named scan</option>
              {scans.map((scan) => (
                <option value={scan.scan_id} key={scan.scan_id}>
                  {scanOptionLabel(scan)}
                </option>
              ))}
            </select>
          </label>
          <p className="muted small">
            Answers use only findings and AI results from the selected scan.
          </p>

          <label>
            Ask Sentinel Core
            <textarea
              rows={3}
              maxLength={2000}
              value={question}
              onChange={(event) => setQuestion(event.target.value)}
              placeholder="What are my biggest risks?"
              required
            />
          </label>

          {suggestions.length ? (
            <div className="copilot-suggestions" aria-label="Suggested questions">
              {suggestions.map((item) => (
                <button
                  type="button"
                  className="btn-ghost btn-small"
                  key={item.question}
                  onClick={() => void ask(item.question)}
                  disabled={!scanId}
                >
                  {item.question}
                </button>
              ))}
            </div>
          ) : null}

          <details className="disclosure">
            <summary>Optional comparison and finding scope</summary>
            <div className="copilot-scope">
              <label>
                Baseline scan
                <select
                  value={baselineScanId}
                  onChange={(event) => setBaselineScanId(event.target.value)}
                >
                  <option value="">Previous completed scan</option>
                  {scans.map((scan) => (
                    <option value={scan.scan_id} key={`base-${scan.scan_id}`}>
                      {scanOptionLabel(scan)}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Finding
                <select
                  value={findingId}
                  onChange={(event) => setFindingId(event.target.value)}
                >
                  <option value="">None</option>
                  {findings.map((finding) => (
                    <option value={finding.finding_id} key={finding.finding_id}>
                      {finding.title}
                      {finding.asset ? ` · ${finding.asset}` : ""}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          </details>

          <button
            className="btn"
            type="submit"
            disabled={loading || !question.trim() || !scanId.trim()}
          >
            {loading ? "Retrieving grounded context…" : "Ask Security Copilot"}
          </button>
        </form>
      </section>

      <div>
      {loading ? (
        <p className="loading">Retrieving Sentinel Core evidence and generating answer…</p>
      ) : null}
      {error ? <p className="error">{error}</p> : null}
      {!loading && !error && !results.length ? (
        <p className="muted copilot-empty">
          Choose a suggested question or ask about your vulnerability data.
          Unsupported question types are rejected safely.
        </p>
      ) : null}
      <div className="copilot-thread">
        {results.map((result) => (
          <SecurityCopilotAnswer
            key={result.turn.turn_id}
            turn={result.turn}
            evidence={result.evidence}
          />
        ))}
      </div>
      </div>
      </div>
    </main>
  );
}
