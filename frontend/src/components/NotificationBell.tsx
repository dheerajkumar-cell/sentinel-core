"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchUnreadCount,
  getStoredToken,
  listNotifications,
  markAllNotificationsRead,
  markNotificationRead,
  type AppNotification,
} from "@/lib/api";

const POLL_MS = 15_000; // Poll every 15 seconds

const severityColors: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#d97706",
  low: "#2563eb",
  info: "#6b7280",
};

const categoryLabels: Record<string, string> = {
  scan_completed: "Scan",
  finding_created: "Finding",
  sync_alert: "Sync",
  general: "Info",
};

export function NotificationBell() {
  const [unread, setUnread] = useState(0);
  const [open, setOpen] = useState(false);
  const [notifications, setNotifications] = useState<AppNotification[]>([]);
  const [loading, setLoading] = useState(false);
  const panelRef = useRef<HTMLDivElement>(null);

  // Poll unread count
  useEffect(() => {
    let active = true;
    const poll = async () => {
      const token = getStoredToken();
      if (!token) return;
      const count = await fetchUnreadCount(token);
      if (active) setUnread(count);
    };
    poll();
    const id = setInterval(poll, POLL_MS);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  // Load notifications when panel opens
  useEffect(() => {
    if (!open) return;
    let active = true;
    const load = async () => {
      const token = getStoredToken();
      if (!token) return;
      setLoading(true);
      const items = await listNotifications(token, {
        channel: "in_app",
        limit: 30,
      });
      if (active) {
        setNotifications(items);
        setLoading(false);
      }
    };
    load();
    return () => {
      active = false;
    };
  }, [open]);

  // Close on outside click
  useEffect(() => {
    if (!open) return;
    const handler = (e: MouseEvent) => {
      if (panelRef.current && !panelRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, [open]);

  const handleMarkRead = useCallback(async (id: string) => {
    const token = getStoredToken();
    if (!token) return;
    await markNotificationRead(token, id);
    setNotifications((prev) =>
      prev.map((n) =>
        n.id === id ? { ...n, read_at: new Date().toISOString() } : n
      )
    );
    setUnread((c) => Math.max(0, c - 1));
  }, []);

  const handleMarkAllRead = useCallback(async () => {
    const token = getStoredToken();
    if (!token) return;
    const count = await markAllNotificationsRead(token);
    setNotifications((prev) =>
      prev.map((n) => ({ ...n, read_at: n.read_at || new Date().toISOString() }))
    );
    setUnread(0);
  }, []);

  return (
    <div style={{ position: "relative" }} ref={panelRef}>
      {/* Bell button */}
      <button
        onClick={() => setOpen((o) => !o)}
        aria-label={`Notifications${unread > 0 ? ` (${unread} unread)` : ""}`}
        style={{
          background: "none",
          border: "none",
          cursor: "pointer",
          padding: "6px",
          position: "relative",
          fontSize: "20px",
          lineHeight: 1,
          color: "var(--text-secondary, #666)",
        }}
      >
        🔔
        {unread > 0 && (
          <span
            style={{
              position: "absolute",
              top: 0,
              right: 0,
              background: "#dc2626",
              color: "#fff",
              fontSize: "10px",
              fontWeight: 600,
              borderRadius: "50%",
              minWidth: "16px",
              height: "16px",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              padding: "0 4px",
            }}
          >
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </button>

      {/* Dropdown panel */}
      {open && (
        <div
          style={{
            position: "absolute",
            top: "100%",
            right: 0,
            width: "380px",
            maxHeight: "480px",
            background: "var(--surface-1, #fff)",
            border: "1px solid var(--border, #e5e5e5)",
            borderRadius: "12px",
            boxShadow: "0 8px 32px rgba(0,0,0,0.12)",
            zIndex: 1000,
            overflow: "hidden",
            display: "flex",
            flexDirection: "column",
          }}
        >
          {/* Header */}
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              padding: "12px 16px",
              borderBottom: "1px solid var(--border, #e5e5e5)",
            }}
          >
            <span style={{ fontWeight: 500, fontSize: "14px" }}>
              Notifications
            </span>
            {unread > 0 && (
              <button
                onClick={handleMarkAllRead}
                style={{
                  background: "none",
                  border: "none",
                  cursor: "pointer",
                  fontSize: "12px",
                  color: "var(--text-accent, #2563eb)",
                  padding: "2px 6px",
                }}
              >
                Mark all read
              </button>
            )}
          </div>

          {/* List */}
          <div
            style={{
              overflowY: "auto",
              flex: 1,
            }}
          >
            {loading && (
              <div
                style={{
                  padding: "24px",
                  textAlign: "center",
                  color: "var(--text-secondary, #888)",
                  fontSize: "13px",
                }}
              >
                Loading…
              </div>
            )}

            {!loading && notifications.length === 0 && (
              <div
                style={{
                  padding: "32px 16px",
                  textAlign: "center",
                  color: "var(--text-secondary, #888)",
                  fontSize: "13px",
                }}
              >
                No notifications yet
              </div>
            )}

            {!loading &&
              notifications.map((n) => (
                <div
                  key={n.id}
                  onClick={() => !n.read_at && handleMarkRead(n.id)}
                  style={{
                    padding: "10px 16px",
                    borderBottom: "1px solid var(--border, #f0f0f0)",
                    cursor: n.read_at ? "default" : "pointer",
                    background: n.read_at
                      ? "transparent"
                      : "var(--bg-accent, #f0f7ff)",
                    transition: "background 0.15s",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "8px",
                      marginBottom: "4px",
                    }}
                  >
                    {/* Severity dot */}
                    <span
                      style={{
                        width: "8px",
                        height: "8px",
                        borderRadius: "50%",
                        background:
                          severityColors[n.severity] || severityColors.info,
                        flexShrink: 0,
                      }}
                    />
                    {/* Category badge */}
                    {n.category && (
                      <span
                        style={{
                          fontSize: "10px",
                          fontWeight: 500,
                          textTransform: "uppercase",
                          letterSpacing: "0.5px",
                          color: "var(--text-secondary, #888)",
                        }}
                      >
                        {categoryLabels[n.category] || n.category}
                      </span>
                    )}
                    {/* Time */}
                    <span
                      style={{
                        fontSize: "11px",
                        color: "var(--text-muted, #aaa)",
                        marginLeft: "auto",
                      }}
                    >
                      {n.created_at
                        ? formatRelative(n.created_at)
                        : ""}
                    </span>
                  </div>
                  <div
                    style={{
                      fontSize: "13px",
                      fontWeight: n.read_at ? 400 : 500,
                      color: "var(--text-primary, #111)",
                      lineHeight: 1.4,
                    }}
                  >
                    {n.subject}
                  </div>
                  <div
                    style={{
                      fontSize: "12px",
                      color: "var(--text-secondary, #666)",
                      lineHeight: 1.4,
                      marginTop: "2px",
                    }}
                  >
                    {n.body.length > 120
                      ? n.body.slice(0, 120) + "…"
                      : n.body}
                  </div>
                </div>
              ))}
          </div>
        </div>
      )}
    </div>
  );
}

function formatRelative(iso: string): string {
  const now = Date.now();
  const then = new Date(iso).getTime();
  const diffMs = now - then;
  const diffMin = Math.floor(diffMs / 60_000);
  if (diffMin < 1) return "just now";
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 7) return `${diffDay}d ago`;
  return new Date(iso).toLocaleDateString();
}
