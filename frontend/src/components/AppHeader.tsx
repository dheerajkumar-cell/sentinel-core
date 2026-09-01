"use client";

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
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
        <circle cx="12" cy="11.3" r="2.6" stroke="currentColor" strokeWidth="1.6" />
        <path d="M12 13.9v3.3" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
      </svg>
    </span>
  );
}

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
      <div className="brand">
        <BrandMark />
        <span>Argus</span>
      </div>
      <nav className="nav">
        {links.map((link) => (
          <Link
            key={link.href}
            href={link.href}
            className={pathname === link.href ? "nav-link active" : "nav-link"}
          >
            {link.label}
          </Link>
        ))}
        <span className="status-pill">
          <span className="dot" />
          Session active
        </span>
        <NotificationBell />
        <button type="button" className="btn-ghost" onClick={logout}>
          Sign out
        </button>
      </nav>
    </header>
  );
}
