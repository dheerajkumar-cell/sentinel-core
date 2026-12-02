"use client";

import type { ReactNode } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { clearStoredToken } from "@/lib/api";
import { NotificationBell } from "./NotificationBell";

function BrandMark() {
  return (
    <span className="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
        <path
          d="M12 2.5 4 5.75v5.6c0 5.1 3.4 9.63 8 10.9 4.6-1.27 8-5.8 8-10.9v-5.6L12 2.5Z"
          stroke="currentColor"
          strokeWidth="1.65"
          strokeLinejoin="round"
        />
        <circle cx="12" cy="11.3" r="2.6" stroke="currentColor" strokeWidth="1.65" />
        <path d="M12 13.9v3.3" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" />
      </svg>
    </span>
  );
}

const NAV_ICONS: Record<string, ReactNode> = {
  "/dashboard": (
    <svg viewBox="0 0 16 16" fill="none" aria-hidden="true" className="nav-icon">
      <rect x="2" y="2" width="5" height="5" rx="1.2" stroke="currentColor" strokeWidth="1.4" />
      <rect x="9" y="2" width="5" height="5" rx="1.2" stroke="currentColor" strokeWidth="1.4" />
      <rect x="2" y="9" width="5" height="5" rx="1.2" stroke="currentColor" strokeWidth="1.4" />
      <rect x="9" y="9" width="5" height="5" rx="1.2" stroke="currentColor" strokeWidth="1.4" />
    </svg>
  ),
  "/scans": (
    <svg viewBox="0 0 16 16" fill="none" aria-hidden="true" className="nav-icon">
      <path
        d="M1.75 8h2.6l1.7-4.2 3.1 8.4 1.9-4.2h3.2"
        stroke="currentColor"
        strokeWidth="1.45"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  ),
  "/discovery": (
    <svg viewBox="0 0 16 16" fill="none" aria-hidden="true" className="nav-icon">
      <circle cx="8" cy="8" r="5.75" stroke="currentColor" strokeWidth="1.4" />
      <path
        d="M2.5 8h11M8 2.25c1.6 1.65 2.4 3.6 2.4 5.75S9.6 12.1 8 13.75c-1.6-1.65-2.4-3.6-2.4-5.75S6.4 3.9 8 2.25Z"
        stroke="currentColor"
        strokeWidth="1.3"
      />
    </svg>
  ),
  "/vulnerability": (
    <svg viewBox="0 0 16 16" fill="none" aria-hidden="true" className="nav-icon">
      <path
        d="M8 1.75 2.75 4v3.8c0 3.45 2.25 6.45 5.25 7.35 3-.9 5.25-3.9 5.25-7.35V4L8 1.75Z"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <path d="M8 5.5v3.2M8 11v.4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  ),
  "/ai-analysis": (
    <svg viewBox="0 0 16 16" fill="none" aria-hidden="true" className="nav-icon">
      <path
        d="m8 1.75 1.45 3.8L13.25 7l-3.8 1.45L8 12.25l-1.45-3.8L2.75 7l3.8-1.45L8 1.75Z"
        stroke="currentColor"
        strokeWidth="1.35"
        strokeLinejoin="round"
      />
      <path d="M12.6 11.4v2.2M11.5 12.5h2.2" stroke="currentColor" strokeWidth="1.35" strokeLinecap="round" />
    </svg>
  ),
  "/security-copilot": (
    <svg viewBox="0 0 16 16" fill="none" aria-hidden="true" className="nav-icon">
      <rect x="1.75" y="2.75" width="12.5" height="10.5" rx="2" stroke="currentColor" strokeWidth="1.4" />
      <path
        d="m4.75 6.25 2.1 1.75-2.1 1.75M8.25 10h2.75"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  ),
};

export function AppHeader() {
  const router = useRouter();
  const pathname = usePathname();

  function logout() {
    clearStoredToken();
    router.push("/");
  }

  const links = [
    { href: "/dashboard", label: "Overview" },
    { href: "/scans", label: "Scans" },
    { href: "/discovery", label: "Asset Scan" },
    { href: "/vulnerability", label: "Vuln Intel" },
    { href: "/ai-analysis", label: "AI Intelligence" },
    { href: "/security-copilot", label: "Security Copilot" },
  ];

  return (
    <header className="header">
      <div className="header-left">
        <Link href="/dashboard" className="brand">
          <BrandMark />
          <span>Argus</span>
        </Link>
      </div>
      <nav className="nav">
        <div className="nav-links">
          {links.map((link) => (
            <Link
              key={link.href}
              href={link.href}
              className={pathname === link.href ? "nav-link active" : "nav-link"}
            >
              {NAV_ICONS[link.href]}
              {link.label}
            </Link>
          ))}
        </div>
        <div className="nav-meta">
          <span className="status-pill">
            <span className="dot" />
            Session active
          </span>
          <NotificationBell />
          <button type="button" className="btn-ghost btn-signout" onClick={logout}>
            Sign out
          </button>
        </div>
      </nav>
    </header>
  );
}
