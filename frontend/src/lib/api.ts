const API_URL =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") ||
  "http://localhost:8000";

export const TOKEN_KEY = "sentinel_access_token";

export type LoginResponse = {
  access_token: string;
  refresh_token?: string;
  token_type?: string;
  expires_in?: number;
};

export type OverviewResponse = {
  total_scans: number;
  queued: number;
  running: number;
  completed: number;
  failed: number;
  cancelled: number;
  open_findings: number;
  risk_score: number;
};

export type Scan = {
  id: string;
  name: string;
  target: string;
  status: string;
  current_stage?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  error_message?: string | null;
  metadata?: Record<string, unknown>;
};

export type Schedule = {
  id: string;
  name: string;
  cron_expression: string;
  target: string;
  enabled: boolean;
  next_run_at?: string | null;
  last_run_at?: string | null;
  created_at?: string | null;
  metadata?: Record<string, unknown>;
};

export type ScheduleType = "once" | "interval" | "cron";
export type IntervalUnit = "minutes" | "hours" | "days";

export type CreateScheduleInput = {
  name: string;
  target: string;
  schedule_type: ScheduleType;
  run_at?: string;
  interval_value?: number;
  interval_unit?: IntervalUnit;
  cron_expression?: string;
  enabled?: boolean;
  metadata?: Record<string, unknown>;
};

async function parseError(res: Response, fallback: string): Promise<string> {
  if (res.status === 401) {
    clearStoredToken();
    if (typeof window !== "undefined" && !window.location.pathname.endsWith("/")) {
      window.location.href = "/?expired=1";
    }
  }
  try {
    const body = await res.json();
    const detail = body.detail ?? body.message ?? fallback;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((d) => (typeof d === "string" ? d : d.msg || JSON.stringify(d)))
        .join("; ");
    }
    return fallback;
  } catch {
    return fallback;
  }
}

function authHeaders(token?: string | null): HeadersInit {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(TOKEN_KEY);
}

export function clearStoredToken(): void {
  if (typeof window !== "undefined") {
    window.localStorage.removeItem(TOKEN_KEY);
  }
}

export async function login(
  email: string,
  password: string
): Promise<LoginResponse> {
  const res = await fetch(`${API_URL}/api/v1/auth/login`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ email, password }),
  });

  if (!res.ok) {
    throw new Error(await parseError(res, "Login failed"));
  }

  return res.json();
}

export async function fetchOverview(token: string): Promise<OverviewResponse> {
  const res = await fetch(`${API_URL}/api/v1/dashboard/overview`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });

  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load overview"));
  }

  return res.json();
}

export async function createScan(
  token: string,
  input: { name: string; target: string; metadata?: Record<string, unknown> }
): Promise<Scan> {
  const res = await fetch(`${API_URL}/api/v1/scans`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify(input),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to start scan"));
  }
  return res.json();
}

export async function listScans(token: string): Promise<Scan[]> {
  const res = await fetch(`${API_URL}/api/v1/scans?limit=50`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load scans"));
  }
  const body = await res.json();
  return body.items ?? [];
}

export async function createSchedule(
  token: string,
  input: CreateScheduleInput
): Promise<Schedule> {
  const res = await fetch(`${API_URL}/api/v1/schedules`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify(input),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to create schedule"));
  }
  return res.json();
}

export async function listSchedules(token: string): Promise<Schedule[]> {
  const res = await fetch(`${API_URL}/api/v1/schedules?limit=50`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load schedules"));
  }
  const body = await res.json();
  return body.items ?? [];
}

export async function deleteSchedule(
  token: string,
  scheduleId: string
): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/schedules/${scheduleId}`, {
    method: "DELETE",
    headers: authHeaders(token),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to delete schedule"));
  }
}

export type TargetKind = "domain" | "organization" | "ip" | "cidr" | "asn";

export type IntelligenceProfile = {
  target: Record<string, unknown>;
  organization: Record<string, unknown>;
  whois: Record<string, unknown>;
  asn: Record<string, unknown>[];
  dns: Record<string, unknown>[];
  certificates: Record<string, unknown>[];
  cloud: Record<string, unknown>[];
  related_domains: string[];
  metadata: Record<string, unknown>;
  confidence_score: number;
};

export type IntelligenceJob = {
  id: string;
  target_value: string;
  target_kind: string;
  status: string;
  profile?: IntelligenceProfile | null;
  error_message?: string | null;
  created_at?: string | null;
  completed_at?: string | null;
};

export async function gatherIntelligence(
  token: string,
  input: {
    value: string;
    kind: TargetKind;
    organization_name?: string;
    use_cache?: boolean;
    sync?: boolean;
  }
): Promise<IntelligenceJob> {
  const res = await fetch(`${API_URL}/api/v1/intelligence/gather`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify({
      use_cache: true,
      sync: false,
      ...input,
    }),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to gather intelligence"));
  }
  return res.json();
}

export async function listIntelligenceJobs(
  token: string
): Promise<IntelligenceJob[]> {
  const res = await fetch(`${API_URL}/api/v1/intelligence/jobs?limit=50`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load intelligence jobs"));
  }
  const body = await res.json();
  return body.items ?? [];
}

export async function getIntelligenceJob(
  token: string,
  jobId: string
): Promise<IntelligenceJob> {
  const res = await fetch(`${API_URL}/api/v1/intelligence/jobs/${jobId}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load intelligence job"));
  }
  return res.json();
}

const TERMINAL = new Set(["completed", "failed", "partial"]);

export async function pollDiscoveryJob(
  token: string,
  jobId: string,
  onUpdate?: (job: DiscoveryJob) => void,
  maxAttempts = 90
): Promise<DiscoveryJob> {
  let current = await getDiscoveryJob(token, jobId);
  onUpdate?.(current);
  for (let i = 0; i < maxAttempts && !TERMINAL.has(current.status); i++) {
    await new Promise((r) => setTimeout(r, 2000));
    current = await getDiscoveryJob(token, jobId);
    onUpdate?.(current);
  }
  return current;
}

export async function pollIntelligenceJob(
  token: string,
  jobId: string,
  onUpdate?: (job: IntelligenceJob) => void,
  maxAttempts = 60
): Promise<IntelligenceJob> {
  let current = await getIntelligenceJob(token, jobId);
  onUpdate?.(current);
  for (let i = 0; i < maxAttempts && !TERMINAL.has(current.status); i++) {
    await new Promise((r) => setTimeout(r, 2000));
    current = await getIntelligenceJob(token, jobId);
    onUpdate?.(current);
  }
  return current;
}

export type DiscoveryJob = {
  id: string;
  target_value: string;
  target_kind: string;
  status: string;
  progress?: number;
  result?: Record<string, unknown> | null;
  error_message?: string | null;
  created_at?: string | null;
  completed_at?: string | null;
};

export async function startAssetDiscovery(
  token: string,
  input: {
    value: string;
    kind: TargetKind;
    organization_name?: string;
    use_cache?: boolean;
    sync?: boolean;
  }
): Promise<DiscoveryJob> {
  const res = await fetch(`${API_URL}/api/v1/discovery/scan`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify({
      use_cache: true,
      sync: false,
      ...input,
    }),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to start discovery"));
  }
  return res.json();
}

export async function listDiscoveryJobs(token: string): Promise<DiscoveryJob[]> {
  const res = await fetch(`${API_URL}/api/v1/discovery/jobs?limit=50`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load discovery jobs"));
  }
  const body = await res.json();
  return body.items ?? [];
}

export async function getDiscoveryJob(
  token: string,
  jobId: string
): Promise<DiscoveryJob> {
  const res = await fetch(`${API_URL}/api/v1/discovery/jobs/${jobId}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load discovery job"));
  }
  return res.json();
}

export async function deleteDiscoveryJob(
  token: string,
  jobId: string,
  password: string
): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/discovery/jobs/${jobId}`, {
    method: "DELETE",
    headers: authHeaders(token),
    body: JSON.stringify({ password }),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to delete discovery scan"));
  }
}

export type ScanMode = "dns" | "web";

export type WebEnumJob = {
  id: string;
  target_value: string;
  hosts?: string[];
  status: string;
  progress?: number;
  result?: WebEnumResult | null;
  error_message?: string | null;
  discovery_job_id?: string | null;
  created_at?: string | null;
  completed_at?: string | null;
};

export type WebEnumResult = {
  schema_version?: string;
  object_type?: string;
  target?: string;
  hosts_input?: string[];
  live_urls?: Array<{
    url?: string;
    host?: string;
    status_code?: number | null;
    title?: string | null;
    content_length?: number | null;
    content_type?: string | null;
    tech?: string[];
    final_url?: string | null;
    source?: string;
  }>;
  paths?: Array<{
    url?: string;
    host?: string;
    path?: string;
    status_code?: number | null;
    content_length?: number | null;
    content_type?: string | null;
    source?: string;
  }>;
  plugins_run?: string[];
  plugins_skipped?: string[];
  plugins_failed?: string[];
};

export async function startWebEnum(
  token: string,
  input: {
    value: string;
    hosts?: string[];
    discovery_job_id?: string;
    sync?: boolean;
  }
): Promise<WebEnumJob> {
  const res = await fetch(`${API_URL}/api/v1/web-enum/scan`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify({
      sync: false,
      ...input,
    }),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to start web enumeration"));
  }
  return res.json();
}

export async function listWebEnumJobs(token: string): Promise<WebEnumJob[]> {
  const res = await fetch(`${API_URL}/api/v1/web-enum/jobs?limit=50`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load web enum jobs"));
  }
  const body = await res.json();
  return body.items ?? [];
}

export async function getWebEnumJob(
  token: string,
  jobId: string
): Promise<WebEnumJob> {
  const res = await fetch(`${API_URL}/api/v1/web-enum/jobs/${jobId}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load web enum job"));
  }
  return res.json();
}

export async function pollWebEnumJob(
  token: string,
  jobId: string,
  onUpdate?: (job: WebEnumJob) => void,
  maxAttempts = 90
): Promise<WebEnumJob> {
  let current = await getWebEnumJob(token, jobId);
  onUpdate?.(current);
  for (let i = 0; i < maxAttempts && !TERMINAL.has(current.status); i++) {
    await new Promise((r) => setTimeout(r, 2000));
    current = await getWebEnumJob(token, jobId);
    onUpdate?.(current);
  }
  return current;
}

export { API_URL };
