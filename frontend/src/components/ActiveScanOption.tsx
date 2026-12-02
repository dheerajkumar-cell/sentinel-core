"use client";

export function ActiveScanOption({
  idPrefix,
  enabled,
  confirmed,
  onEnabledChange,
  onConfirmedChange,
}: {
  idPrefix: string;
  enabled: boolean;
  confirmed: boolean;
  onEnabledChange: (value: boolean) => void;
  onConfirmedChange: (value: boolean) => void;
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
            if (!e.target.checked) onConfirmedChange(false);
          }}
        />
        <span>Active scan (intrusive)</span>
      </label>
      <p className="muted small">
        Passive scans only fingerprint and check for exposures. Active scans
        also run Nuclei CVE and vulnerability templates that send real
        exploit probes, plus a ZAP active attack when the server enables it.
        This is where most high and critical findings come from.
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
        </>
      ) : null}
    </div>
  );
}
