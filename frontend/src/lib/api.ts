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

export type FindingsBreakdown = {
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
};

export type ActivityItem = {
  type: string;
  id: string;
  name?: string | null;
  target?: string | null;
  status?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
};

export type ActivityResponse = {
  items: ActivityItem[];
  count: number;
};

export async function fetchFindingsBreakdown(
  token: string
): Promise<FindingsBreakdown> {
  const res = await fetch(`${API_URL}/api/v1/dashboard/findings/breakdown`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });

  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load findings breakdown"));
  }

  return res.json();
}

export async function fetchActivity(
  token: string,
  limit = 20
): Promise<ActivityResponse> {
  const params = new URLSearchParams({ limit: String(limit) });
  const res = await fetch(`${API_URL}/api/v1/dashboard/activity?${params}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });

  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load activity"));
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

export async function cancelScan(token: string, scanId: string): Promise<Scan> {
  const res = await fetch(`${API_URL}/api/v1/scans/${scanId}/cancel`, {
    method: "POST",
    headers: authHeaders(token),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to cancel scan"));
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

export async function updateSchedule(
  token: string,
  scheduleId: string,
  input: {
    name?: string;
    target?: string;
    enabled?: boolean;
    metadata?: Record<string, unknown>;
  }
): Promise<Schedule> {
  const res = await fetch(`${API_URL}/api/v1/schedules/${scheduleId}`, {
    method: "PATCH",
    headers: authHeaders(token),
    body: JSON.stringify(input),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to update schedule"));
  }
  return res.json();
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

export type ClassifiedAsset = {
  hostname: string;
  fqdn: string;
  ip?: string[];
  asset_type?: string;
  asset_state?: string;
  exposure?: string;
  internet_reachable?: boolean | null;
  network_type?: string;
  cloud_provider?: string | null;
  cdn?: string | null;
  load_balancer?: string | null;
  reverse_proxy?: string | null;
  dns_health?: string;
  dangling_candidate?: string;
  dnssec?: boolean | null;
  email_configured?: boolean | null;
  dns_stale?: boolean | null;
  wildcard_dns?: boolean;
  confidence?: number;
  reasoning?: string[];
  classification?: Record<string, unknown>;
};

export type ClassificationSummary = {
  total_assets?: number;
  external_assets?: number;
  internal_assets?: number;
  unknown_assets?: number;
  live_assets?: number;
  dead_assets?: number;
  dangling_dns_candidates?: number;
  broken_dns_records?: number;
  wildcard_dns?: number;
  cloud_hosted_assets?: number;
  cdn_protected_assets?: number;
};

export type ClassificationResult = {
  schema_version?: string;
  object_type?: string;
  target?: Record<string, unknown>;
  summary?: ClassificationSummary;
  assets?: ClassifiedAsset[];
  pipeline_status?: Record<string, unknown>;
  source_refs?: Record<string, unknown>;
};

export type ClassificationJob = {
  id: string;
  target_value: string;
  target_kind: string;
  status: string;
  progress?: number;
  result?: ClassificationResult | null;
  error_message?: string | null;
  created_at?: string | null;
  completed_at?: string | null;
};

export async function startAssetClassification(
  token: string,
  input: {
    value: string;
    kind: TargetKind;
    organization_name?: string;
    discovery_result: Record<string, unknown>;
    intelligence_profile?: Record<string, unknown> | null;
    use_cache?: boolean;
    sync?: boolean;
  }
): Promise<ClassificationJob> {
  const res = await fetch(`${API_URL}/api/v1/classification/classify`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify({
      use_cache: false,
      sync: false,
      ...input,
    }),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to start classification"));
  }
  return res.json();
}

export async function listClassificationJobs(
  token: string
): Promise<ClassificationJob[]> {
  const res = await fetch(`${API_URL}/api/v1/classification/jobs?limit=50`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load classification jobs"));
  }
  const body = await res.json();
  return body.items ?? [];
}

export async function getClassificationJob(
  token: string,
  jobId: string
): Promise<ClassificationJob> {
  const res = await fetch(`${API_URL}/api/v1/classification/jobs/${jobId}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load classification job"));
  }
  return res.json();
}

export async function pollClassificationJob(
  token: string,
  jobId: string,
  onUpdate?: (job: ClassificationJob) => void,
  // 5 minutes. Classification is time-boxed server-side (AC_DNS_MAX_SECONDS),
  // so this only has to cover a busy worker queue.
  maxAttempts = 150
): Promise<ClassificationJob> {
  let current = await getClassificationJob(token, jobId);
  onUpdate?.(current);
  for (let i = 0; i < maxAttempts && !TERMINAL.has(current.status); i++) {
    await new Promise((r) => setTimeout(r, 2000));
    current = await getClassificationJob(token, jobId);
    onUpdate?.(current);
  }
  return current;
}

export type InfraPort = {
  port: number;
  protocol?: string;
  state?: string;
  service?: string | null;
  version?: string | null;
  banner?: string | null;
  tls?: boolean | null;
  host_script_output?: string[];
  scanner_sources?: string[];
  confidence?: number;
};

export type InfraService = {
  port: number;
  protocol?: string;
  service?: string | null;
  version?: string | null;
  tls?: boolean | null;
  confidence?: number;
};

export type InfraHttp = {
  status?: number | null;
  title?: string | null;
  headers?: Record<string, string>;
  cookies?: string[];
  technologies?: string[];
  redirects?: string[];
  response_time_ms?: number | null;
  http_version?: string | null;
  https?: boolean | null;
  content_length?: number | null;
  content_type?: string | null;
  server?: string | null;
  favicon_hash?: string | null;
  url?: string | null;
};

export type InfraTechnology = {
  name: string;
  version?: string | null;
  confidence?: number;
  categories?: string[];
  source?: string | null;
};

export type InfraScreenshot = {
  url?: string | null;
  hostname?: string | null;
  path?: string | null;
  content_type?: string | null;
  captured_at?: string | null;
  status?: string | null;
};

export type InfraAsset = {
  asset_id: string;
  asset?: string | null;
  hostname: string;
  ip?: string[];
  ports?: InfraPort[];
  services?: InfraService[];
  http?: InfraHttp | null;
  operating_system?: string | null;
  technologies?: InfraTechnology[];
  screenshots?: InfraScreenshot[];
  scan_metadata?: Record<string, unknown>;
  skipped?: boolean;
  skipped_reason?: string | null;
};

export type InfrastructureSummary = {
  total_hosts?: number;
  total_live_hosts?: number;
  total_live_assets?: number;
  assets_scanned?: number;
  assets_skipped?: number;
  total_open_ports?: number;
  open_ports?: number;
  services?: number;
  http_services?: number;
  https_services?: number;
  screenshots?: number;
  top_technologies?: Array<{ name: string; count: number }>;
  operating_systems?: Array<{ name: string; count: number }>;
  most_common_ports?: Array<{ port: number; count: number }>;
  most_common_services?: Array<{ name: string; count: number }>;
  most_common_technologies?: Array<{ name: string; count: number }>;
  top_web_servers?: Array<{ name: string; count: number }>;
  top_frameworks?: Array<{ name: string; count: number }>;
};

export type InfrastructureResult = {
  schema_version?: string;
  object_type?: string;
  target?: Record<string, unknown>;
  summary?: InfrastructureSummary;
  assets?: InfraAsset[];
  scan_metadata?: Record<string, unknown>;
  pipeline_status?: Record<string, unknown>;
};

export type InfrastructureJob = {
  id: string;
  target_value: string;
  target_kind: string;
  status: string;
  progress?: number;
  result?: InfrastructureResult | null;
  error_message?: string | null;
  created_at?: string | null;
  completed_at?: string | null;
};

export async function startInfrastructureScan(
  token: string,
  input: {
    value: string;
    kind: TargetKind;
    organization_name?: string;
    classification_result: Record<string, unknown>;
    discovery_result?: Record<string, unknown> | null;
    intelligence_profile?: Record<string, unknown> | null;
    use_cache?: boolean;
    sync?: boolean;
  }
): Promise<InfrastructureJob> {
  const res = await fetch(`${API_URL}/api/v1/infrastructure/scan`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify({
      use_cache: false,
      sync: false,
      ...input,
    }),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to start infrastructure scan"));
  }
  return res.json();
}

export async function getInfrastructureJob(
  token: string,
  jobId: string
): Promise<InfrastructureJob> {
  const res = await fetch(`${API_URL}/api/v1/infrastructure/jobs/${jobId}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load infrastructure job"));
  }
  return res.json();
}

export async function listInfrastructureJobs(
  token: string
): Promise<InfrastructureJob[]> {
  const res = await fetch(`${API_URL}/api/v1/infrastructure/jobs?limit=50`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load infrastructure jobs"));
  }
  const body = await res.json();
  return body.items ?? [];
}

export async function pollInfrastructureJob(
  token: string,
  jobId: string,
  onUpdate?: (job: InfrastructureJob) => void,
  maxAttempts = 120
): Promise<InfrastructureJob> {
  let current = await getInfrastructureJob(token, jobId);
  onUpdate?.(current);
  for (let i = 0; i < maxAttempts && !TERMINAL.has(current.status); i++) {
    await new Promise((r) => setTimeout(r, 2000));
    current = await getInfrastructureJob(token, jobId);
    onUpdate?.(current);
  }
  return current;
}

export async function getInfrastructureReport(
  token: string,
  jobId: string
): Promise<InfrastructureResult> {
  const res = await fetch(
    `${API_URL}/api/v1/infrastructure/jobs/${jobId}/report`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load infrastructure report"));
  }
  return res.json();
}

export async function getInfrastructureScreenshot(
  token: string,
  jobId: string,
  path: string
): Promise<Blob> {
  const params = new URLSearchParams({ path });
  const res = await fetch(
    `${API_URL}/api/v1/infrastructure/jobs/${jobId}/screenshot?${params}`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load screenshot"));
  }
  return res.blob();
}

export function scannableInfrastructureAssets(
  result?: InfrastructureResult | null
): InfraAsset[] {
  return (result?.assets || []).filter(
    (a) =>
      !a.skipped &&
      (Boolean(a.hostname?.trim()) || Boolean((a.ip || []).length))
  );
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
  api_endpoints?: Array<{
    url?: string;
    host?: string;
    path?: string;
    method?: string;
    status_code?: number | null;
    content_type?: string | null;
    source?: string;
    spec_url?: string | null;
    operation_id?: string | null;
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

/* ── Vulnerability Intelligence ─────────────────────────────────────── */

export type VulnSeverity = "critical" | "high" | "medium" | "low" | "info";

export type FindingEnrichment = {
  enriched?: boolean;
  sources?: string[];
  provenance?: Array<{ field: string; source: string; confidence: number }>;
  cves?: string[];
  cwes?: string[];
  cvss_version?: string | null;
  cvss_vector?: string | null;
  affected_product?: string | null;
  affected_version?: string | null;
};

export type ThreatIntelProvenance = {
  provider?: string;
  fetched_at?: string;
  identifier?: string;
};

export type NvdThreatIntel = {
  cvss?: number | null;
  cvss_version?: string | null;
  cvss_vector?: string | null;
  severity?: string | null;
  published?: string | null;
  description?: string | null;
  references?: string[];
  provenance?: ThreatIntelProvenance;
};

export type CisaKevThreatIntel = {
  known_exploited?: boolean | null;
  date_added?: string | null;
  ransomware_use?: string | null;
  provenance?: ThreatIntelProvenance | null;
};

export type EpssThreatIntel = {
  probability?: number | null;
  percentile?: number | null;
  provenance?: ThreatIntelProvenance;
};

export type MitreTechnique = {
  id?: string;
  name?: string | null;
  url?: string | null;
  mapped_from?: string | null;
  provenance?: ThreatIntelProvenance;
};

export type AbuseIpdbIntel = {
  abuse_confidence_score?: number | null;
  total_reports?: number | null;
  country_code?: string | null;
  isp?: string | null;
  usage_type?: string | null;
  provenance?: ThreatIntelProvenance;
};

export type VirusTotalIntel = {
  malicious?: number | null;
  suspicious?: number | null;
  harmless?: number | null;
  undetected?: number | null;
  reputation?: number | null;
  provenance?: ThreatIntelProvenance;
};

export type FindingThreatIntelligence = {
  cve?: string | null;
  nvd?: NvdThreatIntel | null;
  cisa_kev?: CisaKevThreatIntel | null;
  epss?: EpssThreatIntel | null;
  mitre_attack?: { techniques?: MitreTechnique[] };
  reputation?: {
    abuseipdb?: AbuseIpdbIntel | null;
    virustotal?: VirusTotalIntel | null;
  };
  sources?: string[];
  fetched_at?: string | null;
  confidence?: number | null;
  unavailable_sources?: string[];
  status?: "attached" | "partial" | "unavailable" | "skipped" | string;
};

export type RiskPriority =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational";

export type RiskBreakdown = {
  severity_contribution?: number | null;
  epss_contribution?: number | null;
  kev_contribution?: number | null;
  exposure_contribution?: number | null;
  asset_criticality_contribution?: number | null;
  evidence_confidence_adjustment?: number | null;
  factors_used?: string[];
  factors_missing?: string[];
  notes?: string[];
};

export type FindingRisk = {
  risk_score?: number | null;
  priority?: RiskPriority | string | null;
  score_breakdown?: RiskBreakdown | null;
  scoring_version?: string | null;
  confidence?: number | null;
  status?: "scored" | "unavailable" | string | null;
};

export type VulnFinding = {
  finding_id: string;
  scan_id?: string | null;
  asset_id: string;
  asset?: string | null;
  scanner: string;
  category: string;
  title: string;
  description: string;
  severity: VulnSeverity;
  cve?: string | null;
  cvss?: number | null;
  cwe?: string | null;
  affected_service?: string | null;
  affected_port?: number | null;
  protocol?: string | null;
  url?: string | null;
  evidence: string;
  references?: string[];
  raw_output_location?: string;
  confidence: number;
  discovered_at: string;
  scanner_evidence?: Array<{
    scanner: string;
    severity: VulnSeverity;
    confidence: number;
    timestamp: string;
    raw_output_location: string;
  }>;
  enrichment?: FindingEnrichment | null;
  threat_intelligence?: FindingThreatIntelligence | null;
  risk?: FindingRisk | null;
  version_match?: FindingVersionMatch | null;
};

/** Present only on CVEs inferred from a fingerprinted product version. */
export type FindingVersionMatch = {
  rule_id: string;
  product: string;
  detected_version: string;
  fingerprint: string;
  source: string;
  affected_ranges: string[];
  kev_listed: boolean;
  conditions: string[];
  method: "version_range";
  verified_by_scanner: boolean;
};

export type ExposureLevel = "critical" | "high" | "medium" | "low" | "minimal";
export type AttackPathSeverity = "critical" | "high" | "medium" | "low";

export type AttackSurfaceService = {
  port: number;
  protocol: string;
  service?: string | null;
  product_version?: string | null;
  exposure_class: string;
  cleartext: boolean;
};

export type AttackSurfaceAsset = {
  asset_id: string;
  label: string;
  ips: string[];
  exposure_score: number;
  exposure_level: ExposureLevel;
  score_factors: string[];
  services: AttackSurfaceService[];
  technologies: string[];
  web_entry_points: number;
  api_endpoints: number;
  finding_counts: Record<string, number>;
  kev_findings: number;
  version_inferred_findings: number;
  secret_findings: number;
  max_risk_score: number;
  top_finding_ids: string[];
};

export type AttackPathStep = {
  order: number;
  tactic: string;
  technique_id?: string | null;
  technique_name?: string | null;
  description: string;
  asset_id?: string | null;
  finding_ids: string[];
  evidence: string[];
};

export type AttackPath = {
  path_id: string;
  rule: string;
  title: string;
  severity: AttackPathSeverity;
  likelihood: "high" | "medium" | "low";
  rationale: string;
  asset_ids: string[];
  finding_ids: string[];
  steps: AttackPathStep[];
  scanner_verified: boolean;
};

export type ExposurePriority = {
  rank: number;
  action: string;
  reason: string;
  asset_ids: string[];
  finding_ids: string[];
  path_ids: string[];
};

export type AttackSurfaceAnalysis = {
  schema_version: string;
  method: "deterministic";
  generated_at: string;
  summary: {
    assets: number;
    exposed_services: number;
    web_entry_points: number;
    remote_admin_exposures: number;
    database_exposures: number;
    container_mgmt_exposures: number;
    cleartext_services: number;
    kev_findings: number;
    version_inferred_kev: number;
    secret_findings: number;
    attack_paths: number;
    critical_paths: number;
    overall_exposure_score: number;
    overall_exposure_level: ExposureLevel;
  };
  assets: AttackSurfaceAsset[];
  attack_paths: AttackPath[];
  priorities: ExposurePriority[];
  limitations: string[];
};

export type VulnCoverage = {
  network: string;
  web: string;
  tls: string;
  api: string;
  authenticated: string;
  skipped_unauthorized: string[];
};

export type VulnIntelligenceResult = {
  schema_version?: string;
  object_type?: string;
  scan_metadata?: {
    scan_id: string;
    started_at?: string | null;
    completed_at?: string | null;
    requested_by?: string | null;
  };
  assets_scanned?: string[];
  findings?: VulnFinding[];
  scanner_statistics?: Array<{
    plugin: string;
    scan_type: string;
    status: string;
    duration_ms?: number;
    findings_count?: number;
    retry_count?: number;
    error?: string | null;
    skipped_reason?: string | null;
  }>;
  coverage?: VulnCoverage;
  confidence?: number;
  execution_summary?: Record<string, unknown>;
  recommendations?: string[];
  next_actions?: string[];
  attack_surface?: AttackSurfaceAnalysis | null;
};

export type VulnCsvStats = {
  rows_read: number;
  rows_skipped: number;
  assets_found: number;
};

export type VulnScanSource = "target" | "csv" | "infrastructure";

export type VulnScanStatus = {
  scan_id: string;
  status: string;
  progress: number;
  name?: string | null;
  target?: string | null;
  target_kind?: string | null;
  source?: VulnScanSource;
  active_scan?: boolean;
  scanners?: string[];
  csv_stats?: VulnCsvStats | null;
  assets_scanned?: number;
  assets_total?: number;
  assets_skipped_no_plan?: number;
  scanner_tasks_completed?: number;
  scanner_tasks_total?: number;
  ai_status?: "queued" | "running" | "completed" | "partial" | "unavailable" | "skipped";
  start_time?: string | null;
  end_time?: string | null;
  duration_seconds?: number | null;
  completed_scanners?: string[];
  running_scanners?: string[];
  failed_scanners?: string[];
  skipped_scanners?: Array<{ scanner: string; reason: string }>;
  scanner_execution_times?: Record<string, number>;
  error_message?: string | null;
  result?: VulnIntelligenceResult | null;
  created_at?: string | null;
  updated_at?: string | null;
};

export type VulnScanAccepted = {
  scan_id: string;
  status: string;
  source?: VulnScanSource;
  csv_stats?: VulnCsvStats | null;
};

export type VulnScanAssetPort = {
  port: number;
  protocol?: string | null;
  state?: string | null;
  service?: string | null;
  tls?: boolean | null;
};

export type VulnScanAsset = {
  asset_id: string;
  hostname?: string | null;
  ip_addresses: string[];
  ports: VulnScanAssetPort[];
  technologies: string[];
  http_url?: string | null;
  planned_scanners: string[];
  plan_reasons: Record<string, string[]>;
};

export type VulnScanResults = {
  scan_id: string;
  status: string;
  target?: string | null;
  findings: VulnFinding[];
  coverage: VulnCoverage;
  statistics: Array<{
    plugin: string;
    scan_type: string;
    status: string;
    duration_ms?: number;
    findings_count?: number;
    retry_count?: number;
    error?: string | null;
    skipped_reason?: string | null;
  }>;
  execution_summary?: Record<string, unknown>;
  confidence?: number;
  recommendations?: string[];
  next_actions?: string[];
  vulnerability_intelligence?: VulnIntelligenceResult | null;
};

/** Scanners used when the analyst does not add Nessus or OpenVAS. */
export const DEFAULT_VULN_SCANNERS = [
  "nmap_nse",
  "nuclei",
  "nikto",
  "zap",
  "testssl",
  "sslscan",
  "api_security",
  "trufflehog",
  "gitleaks",
  "detect_secrets",
] as const;

export function vulnerabilityScanners(options: {
  nessus?: boolean;
  openvas?: boolean;
}): string[] {
  const network = ["nmap_nse"];
  if (options.nessus) network.push("nessus");
  if (options.openvas) network.push("openvas");
  return [...network, ...DEFAULT_VULN_SCANNERS.slice(1)];
}

export async function startVulnerabilityScan(
  token: string,
  input: {
    target: string;
    sync?: boolean;
    name?: string;
    activeScan?: boolean;
    scanners?: string[];
  }
): Promise<VulnScanAccepted> {
  const res = await fetch(`${API_URL}/api/v1/vulnerability/scan`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify({
      target: input.target,
      sync: input.sync ?? false,
      name: input.name?.trim() || undefined,
      active_scan: input.activeScan ?? false,
      ...(input.scanners ? { scanners: input.scanners } : {}),
    }),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to start vulnerability scan"));
  }
  return res.json();
}

/**
 * Bulk mode — upload an Infrastructure Discovery CSV export directly. The
 * CSV is the source of truth: every asset it describes is scanned
 * automatically (no target required). Mirrors the curl flow:
 * `POST /api/v1/vulnerability/scan -F file=@forinfo.csv`.
 */
export async function startVulnerabilityScanCsv(
  token: string,
  file: File,
  opts?: { sync?: boolean; name?: string; activeScan?: boolean; scanners?: string[] }
): Promise<VulnScanAccepted> {
  const form = new FormData();
  form.append("file", file);
  form.append("sync", String(opts?.sync ?? false));
  form.append("active_scan", String(opts?.activeScan ?? false));
  if (opts?.scanners?.length) form.append("scanners", opts.scanners.join(","));
  if (opts?.name?.trim()) form.append("name", opts.name.trim());
  const res = await fetch(`${API_URL}/api/v1/vulnerability/scan`, {
    method: "POST",
    // Do not set Content-Type — the browser adds the multipart boundary.
    headers: { Authorization: `Bearer ${token}` },
    body: form,
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to start CSV vulnerability scan"));
  }
  return res.json();
}

/**
 * Pipeline mode — POST the Infrastructure Discovery JSON report
 * (`GET /api/v1/infrastructure/jobs/{id}/report`) as `infrastructure_result`.
 */
export async function startVulnerabilityScanFromInfrastructure(
  token: string,
  infrastructureResult: Record<string, unknown>,
  opts?: { sync?: boolean; name?: string }
): Promise<VulnScanAccepted> {
  const res = await fetch(`${API_URL}/api/v1/vulnerability/scan`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify({
      infrastructure_result: infrastructureResult,
      sync: opts?.sync ?? false,
      name: opts?.name?.trim() || undefined,
    }),
  });
  if (!res.ok) {
    throw new Error(
      await parseError(res, "Failed to start infrastructure vulnerability scan")
    );
  }
  return res.json();
}

export async function getVulnerabilityScanAssets(
  token: string,
  scanId: string
): Promise<{ scan_id: string; assets: VulnScanAsset[] }> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/scan/${scanId}/assets`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load scan assets"));
  }
  return res.json();
}

export async function getVulnerabilityScan(
  token: string,
  scanId: string
): Promise<VulnScanStatus> {
  const res = await fetch(`${API_URL}/api/v1/vulnerability/scan/${scanId}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load vulnerability scan"));
  }
  return res.json();
}

export async function listVulnerabilityScans(
  token: string,
  opts?: { status?: string; limit?: number; offset?: number }
): Promise<{ items: VulnScanStatus[]; total: number; limit: number; offset: number }> {
  const params = new URLSearchParams();
  if (opts?.status) params.set("status", opts.status);
  params.set("limit", String(opts?.limit ?? 50));
  params.set("offset", String(opts?.offset ?? 0));
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/scans?${params}`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load vulnerability scans"));
  }
  return res.json();
}

export async function getVulnerabilityScanResults(
  token: string,
  scanId: string
): Promise<VulnScanResults> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/scan/${scanId}/results`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load vulnerability results"));
  }
  return res.json();
}

export async function getVulnerabilityAttackSurface(
  token: string,
  scanId: string
): Promise<AttackSurfaceAnalysis> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/scan/${scanId}/attack-surface`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load attack surface"));
  }
  return res.json();
}

export async function pollVulnerabilityScan(
  token: string,
  scanId: string,
  onUpdate?: (job: VulnScanStatus) => void
): Promise<VulnScanStatus> {
  const terminal = new Set(["completed", "failed", "cancelled", "partial"]);
  let current = await getVulnerabilityScan(token, scanId);
  let consecutiveFailures = 0;
  onUpdate?.(current);
  while (!terminal.has(current.status)) {
    await new Promise((r) => setTimeout(r, 2000));
    try {
      current = await getVulnerabilityScan(token, scanId);
      consecutiveFailures = 0;
      onUpdate?.(current);
    } catch (error) {
      consecutiveFailures += 1;
      if (consecutiveFailures >= 5) throw error;
    }
  }
  return current;
}

export async function pollVulnerabilityAI(
  token: string,
  scanId: string,
  onUpdate?: (job: VulnScanStatus) => void
): Promise<VulnScanStatus> {
  let current = await getVulnerabilityScan(token, scanId);
  let consecutiveFailures = 0;
  onUpdate?.(current);
  while (current.ai_status === "queued" || current.ai_status === "running") {
    await new Promise((resolve) => setTimeout(resolve, 3000));
    try {
      current = await getVulnerabilityScan(token, scanId);
      consecutiveFailures = 0;
      onUpdate?.(current);
    } catch (error) {
      consecutiveFailures += 1;
      if (consecutiveFailures >= 5) throw error;
    }
  }
  return current;
}

export async function downloadVulnerabilityExport(
  token: string,
  scanId: string,
  format: "csv" | "pdf"
): Promise<void> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/scan/${scanId}/export?format=${format}`,
    {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: format === "pdf" ? "application/pdf" : "text/csv",
      },
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, `Failed to export ${format.toUpperCase()}`));
  }
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") || "";
  const match = /filename="?([^"]+)"?/i.exec(cd);
  const filename = match?.[1] || `vuln-findings-${scanId}.${format}`;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function listVulnerabilityFindings(
  token: string,
  opts?: {
    scan_id?: string;
    severity?: string;
    scanner?: string;
    limit?: number;
    offset?: number;
  }
): Promise<{ items: VulnFinding[]; total: number; limit: number; offset: number }> {
  const params = new URLSearchParams();
  if (opts?.scan_id) params.set("scan_id", opts.scan_id);
  if (opts?.severity) params.set("severity", opts.severity);
  if (opts?.scanner) params.set("scanner", opts.scanner);
  params.set("limit", String(opts?.limit ?? 50));
  params.set("offset", String(opts?.offset ?? 0));
  const res = await fetch(`${API_URL}/api/v1/vulnerability/findings?${params}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load findings"));
  }
  return res.json();
}

export type AiClassification =
  | "likely_valid"
  | "needs_review"
  | "likely_false_positive";

export type AiAnalysisStatus =
  | "available"
  | "partial"
  | "completed"
  | "unavailable";

export type AiDetailedAssessment = {
  executive_summary: string;
  evidence_analysis: Array<{
    evidence_id: string;
    impact: "supports" | "weakens" | "context";
    interpretation: string;
  }>;
  risk_interpretation: string;
  uncertainties: string[];
  analyst_next_steps: string[];
  remediation_guidance: string[];
};

export type AiFindingAnalysisContent = {
  status: "available" | "partial" | "unavailable";
  summary: string;
  classification: AiClassification;
  confidence: number;
  reason_codes: string[];
  evidence_analysis: {
    supporting_signals: Array<{
      summary: string;
      evidence_references: string[];
    }>;
    missing_or_weak_signals: Array<{
      summary: string;
      evidence_references: string[];
    }>;
  };
  environment_context: string;
  risk_explanation: {
    summary: string;
    factors: Array<{
      factor: string;
      explanation: string;
      evidence_references: string[];
    }>;
  };
  verification_steps: string[];
  potential_impact: {
    assessment: string;
    certainty: "confirmed" | "supported" | "possible" | "requires_validation";
  };
  remediation: {
    summary: string;
    steps: string[];
    evidence_based: boolean;
  };
  supporting_evidence: string[];
  requires_human_review: boolean;
};

export type AiAnalysis = {
  analysis_id: string;
  finding_id: string;
  classification?: AiClassification | null;
  confidence?: number | null;
  reason_codes: string[];
  explanation?: string | null;
  supporting_evidence: string[];
  requires_human_review: boolean;
  detailed_assessment?: AiDetailedAssessment | null;
  finding_analysis?: AiFindingAnalysisContent | null;
  scan_id?: string | null;
  analysis_type: string;
  schema_version: string;
  context_version: string;
  context_fingerprint?: string | null;
  provider: string;
  model: string;
  model_version?: string | null;
  prompt_schema_version: string;
  created_at: string;
  status: AiAnalysisStatus;
  failure_reason?: string | null;
  reused?: boolean;
};

export type AnalystDecision =
  | "confirm_valid"
  | "mark_false_positive"
  | "needs_review";

export type AnalystFeedback = {
  feedback_id: string;
  finding_id: string;
  analysis_id: string;
  analyst_decision: AnalystDecision;
  comment?: string | null;
  analyst_id?: string | null;
  created_at: string;
};

export type AiAnalysisOverview = {
  total_analyzed: number;
  likely_valid: number;
  needs_review: number;
  likely_false_positive: number;
  unavailable: number;
  average_confidence: number;
  high_importance_insights: number;
  requires_validation: number;
};

export type AiInsightCategory =
  | "risk_concentration"
  | "attack_surface"
  | "technology"
  | "vulnerability_cluster"
  | "prioritization"
  | "remediation_opportunity"
  | "anomaly";

export type AiInsightImportance =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational";

export type AiSecurityInsight = {
  insight_id: string;
  scan_analysis_id: string;
  scan_id: string;
  title: string;
  category: AiInsightCategory;
  importance: AiInsightImportance;
  summary: string;
  supporting_evidence: string[];
  confidence: number;
  recommended_action: string;
  requires_validation: boolean;
  created_at: string;
};

export type AiInsightFeedbackDecision =
  | "helpful"
  | "not_helpful"
  | "incorrect"
  | "requires_investigation";

export type AiInsightFeedback = {
  feedback_id: string;
  insight_id: string;
  scan_id: string;
  analyst_decision: AiInsightFeedbackDecision;
  comment?: string | null;
  analyst_id?: string | null;
  created_at: string;
};

export type AiScanAnalysis = {
  analysis_id: string;
  scan_id: string;
  scan_summary?: {
    overall_assessment: string;
    executive_summary: string;
    technical_summary: string;
    key_risk_areas: string[];
    priority_actions: string[];
    supporting_evidence: string[];
  } | null;
  provider: string;
  model: string;
  model_version?: string | null;
  prompt_version: string;
  schema_version: string;
  context_version: string;
  context_fingerprint: string;
  status: AiAnalysisStatus;
  failure_reason?: string | null;
  created_at: string;
  insights: AiSecurityInsight[];
  reused?: boolean;
};

export type CopilotIntent =
  | "highest_risk_assets"
  | "finding_explanation"
  | "vulnerability_search"
  | "kev_assets"
  | "high_epss_vulnerabilities"
  | "remediation_priority"
  | "scan_comparison"
  | "general_security_summary";

export type CopilotEvidence = {
  evidence_id: string;
  evidence_type: "finding" | "asset" | "scan" | "insight" | "aggregate";
  title: string;
  facts: Record<string, unknown>;
  finding_id?: string | null;
  asset_id?: string | null;
  scan_id?: string | null;
  insight_id?: string | null;
  timestamp?: string | null;
};

export type CopilotAnswer = {
  answer: string;
  answer_type: "summary" | "list" | "explanation" | "comparison";
  key_points: string[];
  evidence_references: string[];
  confidence: number;
  limitations: string[];
  requires_validation: boolean;
};

export type CopilotTurn = {
  turn_id: string;
  conversation_id: string;
  sequence: number;
  user_question: string;
  plan: {
    intent: CopilotIntent;
    filters: Record<string, unknown>;
  };
  retrieval_fingerprint: string;
  answer: CopilotAnswer;
  evidence_references: string[];
  provider: string;
  model: string;
  model_version?: string | null;
  prompt_version: string;
  schema_version: string;
  context_version: string;
  status: "available" | "partial" | "unavailable";
  failure_reason?: string | null;
  reused?: boolean;
  created_at: string;
};

export type CopilotQueryResult = {
  conversation: {
    conversation_id: string;
    created_by?: string | null;
    scope_scan_id?: string | null;
    title?: string | null;
    status: "active" | "closed";
    created_at: string;
    updated_at: string;
  };
  turn: CopilotTurn;
  evidence: CopilotEvidence[];
};

export type AiAnalysisItem = {
  analysis: AiAnalysis;
  finding: VulnFinding;
};

export type AiAnalysisListResponse = {
  overview: AiAnalysisOverview;
  items: AiAnalysisItem[];
  total: number;
  limit: number;
  offset: number;
};

export type AiAnalysisDetailResponse = {
  analysis: AiAnalysis;
  finding: VulnFinding;
  feedback: AnalystFeedback[];
};

export async function listAiAnalyses(
  token: string,
  opts?: {
    classification?: string;
    severity?: string;
    priority?: string;
    min_confidence?: number;
    status?: string;
    scan_id?: string;
    limit?: number;
    offset?: number;
  }
): Promise<AiAnalysisListResponse> {
  const params = new URLSearchParams();
  if (opts?.classification) params.set("classification", opts.classification);
  if (opts?.severity) params.set("severity", opts.severity);
  if (opts?.priority) params.set("priority", opts.priority);
  if (opts?.min_confidence != null) {
    params.set("min_confidence", String(opts.min_confidence));
  }
  if (opts?.status) params.set("status", opts.status);
  if (opts?.scan_id) params.set("scan_id", opts.scan_id);
  params.set("limit", String(opts?.limit ?? 100));
  params.set("offset", String(opts?.offset ?? 0));
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis?${params}`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load AI analyses"));
  }
  return res.json();
}

export async function listAiInsights(
  token: string,
  opts?: {
    category?: string;
    importance?: string;
    min_confidence?: number;
    requires_validation?: boolean;
    scan_id?: string;
    limit?: number;
    offset?: number;
  }
): Promise<{
  items: AiSecurityInsight[];
  total: number;
  limit: number;
  offset: number;
}> {
  const params = new URLSearchParams();
  if (opts?.category) params.set("category", opts.category);
  if (opts?.importance) params.set("importance", opts.importance);
  if (opts?.min_confidence != null) {
    params.set("min_confidence", String(opts.min_confidence));
  }
  if (opts?.requires_validation != null) {
    params.set("requires_validation", String(opts.requires_validation));
  }
  if (opts?.scan_id) params.set("scan_id", opts.scan_id);
  params.set("limit", String(opts?.limit ?? 100));
  params.set("offset", String(opts?.offset ?? 0));
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis/insights?${params}`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load AI insights"));
  }
  return res.json();
}

export async function getAiScanAnalysis(
  token: string,
  scanId: string
): Promise<AiScanAnalysis | null> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis/scans/${scanId}/summary`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (res.status === 404) return null;
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load AI scan summary"));
  }
  return res.json();
}

export async function analyzeAiScan(
  token: string,
  scanId: string
): Promise<AiScanAnalysis> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis/scans/${scanId}/analyze`,
    {
      method: "POST",
      headers: authHeaders(token),
    }
  );
  if (res.status === 502) {
    throw new Error(
      "Analyse timed out waiting for the model. Wait a minute, then refresh — the scan summary may already be saved."
    );
  }
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to analyse scan"));
  }
  return res.json();
}

export async function submitAiInsightFeedback(
  token: string,
  insightId: string,
  input: {
    analyst_decision: AiInsightFeedbackDecision;
    comment?: string;
  }
): Promise<AiInsightFeedback> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis/insights/${insightId}/feedback`,
    {
      method: "POST",
      headers: authHeaders(token),
      body: JSON.stringify(input),
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to submit insight feedback"));
  }
  return res.json();
}

export async function getAiAnalysis(
  token: string,
  findingId: string
): Promise<AiAnalysisDetailResponse> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis/${findingId}`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load AI analysis"));
  }
  return res.json();
}

export async function submitAiAnalysisFeedback(
  token: string,
  findingId: string,
  input: {
    analysis_id: string;
    analyst_decision: AnalystDecision;
    comment?: string;
  }
): Promise<AnalystFeedback> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis/${findingId}/feedback`,
    {
      method: "POST",
      headers: authHeaders(token),
      body: JSON.stringify(input),
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to submit feedback"));
  }
  return res.json();
}

export async function getCopilotSuggestions(
  token: string
): Promise<Array<{ question: string; intent_hint: CopilotIntent }>> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis/copilot/suggestions`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load Copilot suggestions"));
  }
  const body = await res.json();
  return body.suggestions || [];
}

export async function querySecurityCopilot(
  token: string,
  input: {
    question: string;
    conversation_id?: string;
    scan_id?: string;
    baseline_scan_id?: string;
    finding_id?: string;
  }
): Promise<CopilotQueryResult> {
  const res = await fetch(
    `${API_URL}/api/v1/vulnerability/ai-analysis/copilot/query`,
    {
      method: "POST",
      headers: authHeaders(token),
      body: JSON.stringify(input),
    }
  );
  if (!res.ok) {
    throw new Error(await parseError(res, "Security Copilot query failed"));
  }
  return res.json();
}

/* ── In-App Notifications ────────────────────────────────────────────── */

export type AppNotification = {
  id: string;
  channel: string;
  recipient: string;
  subject: string;
  body: string;
  status: string;
  severity: string;
  category: string | null;
  created_by: string | null;
  created_at: string | null;
  sent_at: string | null;
  read_at: string | null;
  metadata: Record<string, unknown>;
};

export async function fetchUnreadCount(token: string): Promise<number> {
  const res = await fetch(`${API_URL}/api/v1/notifications/unread-count`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });
  if (!res.ok) return 0;
  const body = await res.json();
  return body.unread ?? 0;
}

export async function listNotifications(
  token: string,
  opts?: {
    channel?: string;
    category?: string;
    unread_only?: boolean;
    limit?: number;
    offset?: number;
  }
): Promise<AppNotification[]> {
  const params = new URLSearchParams();
  if (opts?.channel) params.set("channel", opts.channel);
  if (opts?.category) params.set("category", opts.category);
  if (opts?.unread_only) params.set("unread_only", "true");
  params.set("limit", String(opts?.limit ?? 50));
  params.set("offset", String(opts?.offset ?? 0));
  const res = await fetch(
    `${API_URL}/api/v1/notifications?${params}`,
    {
      method: "GET",
      headers: authHeaders(token),
      cache: "no-store",
    }
  );
  if (!res.ok) return [];
  const body = await res.json();
  return body.items ?? [];
}

export async function markNotificationRead(
  token: string,
  notificationId: string
): Promise<void> {
  await fetch(`${API_URL}/api/v1/notifications/${notificationId}/read`, {
    method: "POST",
    headers: authHeaders(token),
  });
}

export async function markAllNotificationsRead(token: string): Promise<number> {
  const res = await fetch(`${API_URL}/api/v1/notifications/mark-all-read`, {
    method: "POST",
    headers: authHeaders(token),
  });
  if (!res.ok) return 0;
  const body = await res.json();
  return body.marked ?? 0;
}

export { API_URL };
