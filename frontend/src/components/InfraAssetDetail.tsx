"use client";

import { useEffect, useState } from "react";
import {
  getInfrastructureScreenshot,
  getStoredToken,
  type InfraAsset,
  type InfraScreenshot,
} from "@/lib/api";

function AuthScreenshot({
  jobId,
  shot,
}: {
  jobId: string;
  shot: InfraScreenshot;
}) {
  const [src, setSrc] = useState<string | null>(null);

  useEffect(() => {
    const token = getStoredToken();
    const path = shot.path;
    if (!token || !path) return;
    let objectUrl: string | null = null;
    let cancelled = false;
    (async () => {
      try {
        const blob = await getInfrastructureScreenshot(token, jobId, path);
        if (cancelled) return;
        objectUrl = URL.createObjectURL(blob);
        setSrc(objectUrl);
      } catch {
        if (!cancelled) setSrc(null);
      }
    })();
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [jobId, shot.path]);

  if (!shot.path) {
    return (
      <p className="muted small">
        {shot.status || "not captured"}
        {shot.url ? ` · ${shot.url}` : ""}
      </p>
    );
  }
  if (!src) {
    return <p className="muted small">Loading {shot.path}…</p>;
  }
  return (
    <figure style={{ margin: "0 0 1rem" }}>
      <img
        src={src}
        alt={shot.url || shot.path}
        style={{
          maxWidth: "100%",
          height: "auto",
          border: "1px solid var(--border, #333)",
        }}
      />
      <figcaption className="muted small">
        {shot.url || shot.path}
        {shot.status ? ` · ${shot.status}` : ""}
      </figcaption>
    </figure>
  );
}

export function InfraAssetDetail({
  asset,
  jobId,
  onClose,
}: {
  asset: InfraAsset;
  jobId?: string | null;
  onClose: () => void;
}) {
  const openPorts = (asset.ports || []).filter((p) => p.state === "open");
  const shots = asset.screenshots || [];

  return (
    <div className="card" style={{ marginBottom: "1.5rem" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          gap: "1rem",
          alignItems: "center",
        }}
      >
        <h2 className="section-title" style={{ margin: 0 }}>
          Asset · {asset.hostname}
        </h2>
        <button type="button" className="btn-ghost btn-small" onClick={onClose}>
          Close
        </button>
      </div>
      <p className="muted">
        IP: <span className="mono">{(asset.ip || []).join(", ") || "—"}</span>
        {asset.operating_system ? ` · OS: ${asset.operating_system}` : ""}
        {asset.http?.url ? (
          <>
            {" · "}
            <a href={asset.http.url} target="_blank" rel="noreferrer">
              {asset.http.url}
            </a>
          </>
        ) : null}
      </p>

      <h3 className="section-title">Open ports / services</h3>
      {openPorts.length === 0 ? (
        <p className="muted">No open ports recorded.</p>
      ) : (
        <div className="table-wrap" style={{ marginBottom: "1rem" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Port</th>
                <th>Service</th>
                <th>TLS</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {openPorts.map((p) => (
                <tr key={`${p.port}-${p.protocol || "tcp"}`}>
                  <td className="mono">
                    {p.port}/{p.protocol || "tcp"}
                  </td>
                  <td>
                    {p.service || "—"}
                    {p.version ? ` ${p.version}` : ""}
                  </td>
                  <td>{p.tls ? "yes" : "—"}</td>
                  <td className="muted small">
                    {(p.scanner_sources || []).join(", ") || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h3 className="section-title">HTTP metadata</h3>
      {asset.http ? (
        <dl className="muted" style={{ marginTop: 0 }}>
          <div>
            Status: {asset.http.status ?? "—"}
            {asset.http.https ? " · HTTPS" : ""}
          </div>
          {asset.http.title ? <div>Title: {asset.http.title}</div> : null}
          {asset.http.server ? <div>Server: {asset.http.server}</div> : null}
          {asset.http.content_type ? (
            <div>Type: {asset.http.content_type}</div>
          ) : null}
        </dl>
      ) : (
        <p className="muted">No HTTP fingerprint.</p>
      )}

      <h3 className="section-title">Technologies</h3>
      {(asset.technologies || []).length === 0 ? (
        <p className="muted">No technologies recorded.</p>
      ) : (
        <p>
          {(asset.technologies || [])
            .map((t) => (t.version ? `${t.name} ${t.version}` : t.name))
            .join(", ")}
        </p>
      )}

      <h3 className="section-title">Screenshots</h3>
      {shots.length === 0 ? (
        <p className="muted">No screenshots for this asset.</p>
      ) : jobId ? (
        shots.map((shot, idx) => (
          <AuthScreenshot
            key={`${shot.path || shot.url || idx}`}
            jobId={jobId}
            shot={shot}
          />
        ))
      ) : (
        <p className="muted small">
          {shots.map((s) => s.path || s.status || "captured").join(", ")}
        </p>
      )}
    </div>
  );
}
