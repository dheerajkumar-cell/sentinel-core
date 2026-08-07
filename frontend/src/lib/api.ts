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
  maxAttempts = 60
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
  path?: string | null;
  content_type?: string | null;
  captured_at?: string | null;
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

/* ── Vulnerability Intelligence ─────────────────────────────────────── */

export type VulnSeverity = "critical" | "high" | "medium" | "low" | "info";

export type VulnFinding = {
  finding_id: string;
  asset_id: string;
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
};

export type VulnCsvStats = {
  rows_read: number;
  rows_skipped: number;
  assets_found: number;
};

export type VulnScanSource = "target" | "csv";

export type VulnScanStatus = {
  scan_id: string;
  status: string;
  progress: number;
  target?: string | null;
  target_kind?: string | null;
  source?: VulnScanSource;
  csv_stats?: VulnCsvStats | null;
  assets_scanned?: number;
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

export async function startVulnerabilityScan(
  token: string,
  input: { target: string; sync?: boolean }
): Promise<VulnScanAccepted> {
  const res = await fetch(`${API_URL}/api/v1/vulnerability/scan`, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify({
      target: input.target,
      sync: input.sync ?? false,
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
  sync = false
): Promise<VulnScanAccepted> {
  const form = new FormData();
  form.append("file", file);
  form.append("sync", String(sync));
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

export async function pollVulnerabilityScan(
  token: string,
  scanId: string,
  onUpdate?: (job: VulnScanStatus) => void,
  maxAttempts = 120
): Promise<VulnScanStatus> {
  const terminal = new Set(["completed", "failed", "cancelled", "partial"]);
  let current = await getVulnerabilityScan(token, scanId);
  onUpdate?.(current);
  for (let i = 0; i < maxAttempts && !terminal.has(current.status); i++) {
    await new Promise((r) => setTimeout(r, 2000));
    current = await getVulnerabilityScan(token, scanId);
    onUpdate?.(current);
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

export { API_URL };
