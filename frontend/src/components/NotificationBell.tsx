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
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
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
    await markAllNotificationsRead(token);
    setNotifications((prev) =>
      prev.map((n) => ({ ...n, read_at: n.read_at || new Date().toISOString() }))
    );
    setUnread(0);
  }, []);

  return (
    <div className="notif-wrap" ref={panelRef}>
      <button
        type="button"
        className={unread > 0 ? "notif-bell has-unread" : "notif-bell"}
        onClick={() => setOpen((o) => !o)}
        aria-label={`Notifications${unread > 0 ? ` (${unread} unread)` : ""}`}
      >
        <svg
          viewBox="0 0 20 20"
          fill="none"
          aria-hidden="true"
          className="notif-bell-icon"
        >
          <path
            d="M10 2.75a4.75 4.75 0 0 0-4.75 4.75v2.6c0 .72-.24 1.42-.68 1.99L3.5 13.5h13l-1.07-1.41a3.25 3.25 0 0 1-.68-1.99V7.5A4.75 4.75 0 0 0 10 2.75Z"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
          <path
            d="M8.25 15.75a1.85 1.85 0 0 0 3.5 0"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
        </svg>
        {unread > 0 ? (
          <span className="notif-count">{unread > 99 ? "99+" : unread}</span>
        ) : null}
      </button>

      {open ? (
        <div className="notif-panel">
          <div className="notif-panel-head">
            <span>Notifications</span>
            {unread > 0 ? (
              <button
                type="button"
                className="notif-mark-all"
                onClick={() => void handleMarkAllRead()}
              >
                Mark all read
              </button>
            ) : null}
          </div>
          <div className="notif-list">
            {loading ? <div className="notif-empty">Loading…</div> : null}
            {!loading && notifications.length === 0 ? (
              <div className="notif-empty">No notifications yet</div>
            ) : null}
            {!loading
              ? notifications.map((n) => (
                  <div
                    key={n.id}
                    className={n.read_at ? "notif-item" : "notif-item unread"}
                    onClick={() => {
                      if (!n.read_at) void handleMarkRead(n.id);
                    }}
                  >
                    <div className="notif-item-meta">
                      <span
                        className="notif-dot"
                        style={{
                          background:
                            severityColors[n.severity] || severityColors.info,
                        }}
                      />
                      {n.category ? (
                        <span className="notif-cat">
                          {categoryLabels[n.category] || n.category}
                        </span>
                      ) : null}
                      <span className="notif-time">
                        {n.created_at ? formatRelative(n.created_at) : ""}
                      </span>
                    </div>
                    <div className="notif-subject">{n.subject}</div>
                    <div className="notif-body">
                      {n.body.length > 120
                        ? `${n.body.slice(0, 120)}…`
                        : n.body}
                    </div>
                  </div>
                ))
              : null}
          </div>
        </div>
      ) : null}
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
