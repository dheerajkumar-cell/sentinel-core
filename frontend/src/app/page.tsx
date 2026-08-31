"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { login, TOKEN_KEY } from "@/lib/api";

const FEATURES = [
  "Automated asset discovery, DNS + certificate intelligence, and org attribution",
  "Infrastructure fingerprinting across ports, services, and technologies",
  "CSV-driven vulnerability pipeline — Nuclei, Nikto, ZAP, testssl, sslscan, secret scanners",
  "Correlated findings with multi-scanner confidence scoring",
];

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("admin@sentinel.local");
  const [password, setPassword] = useState("ChangeMe123!");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    if (params.get("expired") === "1") {
      setError("Session expired. Please sign in again.");
    }
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const data = await login(email, password);
      if (typeof window !== "undefined") {
        window.localStorage.setItem(TOKEN_KEY, data.access_token);
      }
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="login-wrap">
      <section className="login-hero">
        <span className="login-hero-badge">Enterprise security research platform</span>
        <h1>
          See your entire attack surface, before someone else does.
        </h1>
        <p className="lead">
          Argus orchestrates discovery, intelligence, classification, and
          vulnerability scanning into one control plane — so your team scans
          once and knows exactly what&apos;s exposed.
        </p>
        <ul className="login-hero-features">
          {FEATURES.map((f) => (
            <li key={f}>{f}</li>
          ))}
        </ul>
      </section>

      <div className="login-panel">
        <div className="card login-card">
          <div className="brand">
            <span className="brand-mark" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                <path
                  d="M12 2.5 4 5.75v5.6c0 5.1 3.4 9.63 8 10.9 4.6-1.27 8-5.8 8-10.9v-5.6L12 2.5Z"
                  stroke="currentColor"
                  strokeWidth="1.6"
                  strokeLinejoin="round"
                />
                <circle cx="12" cy="11.3" r="2.6" stroke="currentColor" strokeWidth="1.6" />
                <path d="M12 13.9v3.3" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
              </svg>
            </span>
            <span>Argus</span>
          </div>
          <h1>Sign in</h1>
          <p className="lead">Access the security research control plane.</p>
          <form onSubmit={onSubmit}>
            {error ? <p className="error">{error}</p> : null}
            <label htmlFor="email">Email</label>
            <input
              id="email"
              type="email"
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button type="submit" disabled={loading} style={{ width: "100%" }}>
              {loading ? "Signing in…" : "Sign in"}
            </button>
          </form>
          <p className="login-hint">
            Local dev stack — default credentials are pre-filled above.
          </p>
        </div>
      </div>
    </div>
  );
}
