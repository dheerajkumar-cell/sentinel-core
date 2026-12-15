"use client";

export function ActiveScanOption({
  idPrefix,
  enabled,
  confirmed,
  includeNessus,
  includeOpenvas,
  onEnabledChange,
  onConfirmedChange,
  onIncludeNessusChange,
  onIncludeOpenvasChange,
}: {
  idPrefix: string;
  enabled: boolean;
  confirmed: boolean;
  includeNessus: boolean;
  includeOpenvas: boolean;
  onEnabledChange: (value: boolean) => void;
  onConfirmedChange: (value: boolean) => void;
  onIncludeNessusChange: (value: boolean) => void;
  onIncludeOpenvasChange: (value: boolean) => void;
}) {
  return (
    <div className={enabled ? "active-scan-option enabled" : "active-scan-option"}>
      <label className="check-row" htmlFor={`${idPrefix}-active`}>
        <input
          id={`${idPrefix}-active`}
          type="checkbox"
          checked={enabled}
          onChange={(e) => {
            onEnabledChange(e.target.checked);
            if (!e.target.checked) {
              onConfirmedChange(false);
              onIncludeNessusChange(false);
              onIncludeOpenvasChange(false);
            }
          }}
        />
        <span>Active scan (intrusive)</span>
      </label>
      <p className="muted small">
        Passive scans only fingerprint and check for exposures. Active scans
        also run Nuclei CVE and vulnerability templates that send real
        exploit probes, plus a ZAP active attack when the server enables it.
        Configured Nessus and OpenVAS servers can be included once active
        scanning is on.
      </p>
      {enabled ? (
        <>
          <p className="active-scan-warning small">
            Active probes can trip a WAF or IDS, get your IP blocked, and
            affect fragile services. Only scan systems you own or have
            written permission to test intrusively.
          </p>
          <label className="check-row" htmlFor={`${idPrefix}-confirm`}>
            <input
              id={`${idPrefix}-confirm`}
              type="checkbox"
              checked={confirmed}
              onChange={(e) => onConfirmedChange(e.target.checked)}
            />
            <span>I am authorized to run intrusive tests against these targets.</span>
          </label>
          <label className="check-row" htmlFor={`${idPrefix}-nessus`}>
            <input
              id={`${idPrefix}-nessus`}
              type="checkbox"
              checked={includeNessus}
              onChange={(e) => onIncludeNessusChange(e.target.checked)}
            />
            <span>Include Nessus</span>
          </label>
          <p className="muted small">
            Nessus runs on the configured standalone server, using the ports
            already found for each asset. It stays off unless this box and
            the server setting are both enabled.
          </p>
          <label className="check-row" htmlFor={`${idPrefix}-openvas`}>
            <input
              id={`${idPrefix}-openvas`}
              type="checkbox"
              checked={includeOpenvas}
              onChange={(e) => onIncludeOpenvasChange(e.target.checked)}
            />
            <span>Include OpenVAS</span>
          </label>
          <p className="muted small">
            OpenVAS runs after Nmap NSE on the configured openvasd engine and
            tests only the ports Nmap found open. It stays off unless this box
            and the server setting are both enabled.
          </p>
        </>
      ) : null}
    </div>
  );
}
