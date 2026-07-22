"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

/** Intelligence is now part of the combined Asset Scan pipeline. */
export default function IntelligenceRedirectPage() {
  const router = useRouter();
  useEffect(() => {
    router.replace("/discovery");
  }, [router]);
  return (
    <main className="shell">
      <p className="muted">Redirecting to Asset Scan…</p>
    </main>
  );
}
