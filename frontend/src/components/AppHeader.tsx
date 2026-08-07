"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { clearStoredToken } from "@/lib/api";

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
  ];

  return (
    <header className="header">
      <div className="brand">
        Argus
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
        <button type="button" className="btn-ghost" onClick={logout}>
          Sign out
        </button>
      </nav>
    </header>
  );
}
