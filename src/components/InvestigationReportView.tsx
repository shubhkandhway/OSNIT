import React, { useState } from 'react';
import {
  AlertTriangle,
  BookmarkCheck,
  BookmarkPlus,
  CheckCircle2,
  Download,
  ExternalLink,
  Info,
  Lock,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type {
  DomainModuleData,
  EmailModuleData,
  InvestigationResult,
  IpModuleData,
  RiskLevel,
  UrlModuleData,
  UsernameModuleData,
} from '../types/osint';
import { exportInvestigationPdf } from '../lib/pdfExport';
import { RiskScoreGauge } from './Charts';
import { PlatformLogo } from './PlatformLogo';

function isSafeHttpUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function ProfileAvatar({
  avatarUrl,
  platformId,
  platformName,
}: {
  avatarUrl?: string | null;
  platformId: string;
  platformName: string;
}) {
  const [imgFailed, setImgFailed] = useState(false);
  const validSrc = !imgFailed && isSafeHttpUrl(avatarUrl) ? avatarUrl! : null;

  return (
    <div className="w-9 h-9 rounded-lg bg-[#0E1528] border border-[#1E2945] flex items-center justify-center shrink-0 overflow-hidden">
      {validSrc ? (
        <img
          src={validSrc}
          alt={`${platformName} public avatar`}
          className="w-full h-full object-cover"
          loading="lazy"
          referrerPolicy="no-referrer"
          onError={() => setImgFailed(true)}
        />
      ) : (
        <PlatformLogo platformId={platformId} className="w-5 h-5" />
      )}
    </div>
  );
}

interface InvestigationReportViewProps {
  result: InvestigationResult;
  isAuthenticated: boolean;
  isSaved: boolean;
  isSaving: boolean;
  onSaveToHistory: () => Promise<void>;
  onSignInRequest: () => void;
}

function getRiskColorClass(level: RiskLevel): string {
  switch (level) {
    case 'critical':
    case 'high':
      return 'text-red-400';
    case 'medium':
      return 'text-amber-400';
    case 'low':
      return 'text-blue-400';
    default:
      return 'text-emerald-400';
  }
}

function DataModeNotice({ mode }: { mode: InvestigationResult['dataMode'] }) {
  if (mode === 'sample') {
    return (
      <div className="bg-purple-950/30 border border-purple-500/40 rounded-lg px-4 py-3 flex items-start gap-3">
        <Info className="w-5 h-5 text-purple-400 shrink-0 mt-0.5" />
        <div className="text-xs text-purple-200 leading-relaxed">
          <span className="font-semibold text-purple-100">Sample Demonstration Data:</span> This view displays an
          explicitly labeled synthetic sample report for format inspection. Do not interpret it as live target telemetry.
        </div>
      </div>
    );
  }
  if (mode === 'partial') {
    return (
      <div className="bg-amber-950/25 border border-amber-500/35 rounded-lg px-4 py-3 flex items-start gap-3">
        <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
        <div className="text-xs text-amber-200 leading-relaxed">
          <span className="font-semibold text-amber-100">Partial Live Coverage:</span> One or more external public OSINT
          sources were unreachable or timed out during collection. See Data Sources below for exact availability.
        </div>
      </div>
    );
  }
  return null;
}

function DomainDetailsSection({ data }: { data: DomainModuleData }) {
  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <h3 className="text-sm font-semibold text-slate-100">DNS Records & Mail Authentication</h3>
          <span className="text-xs font-mono text-slate-400">{data.domain}</span>
        </div>

        <dl className="space-y-3 text-xs">
          <div className="grid grid-cols-3 gap-2 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">IPv4 (A)</dt>
            <dd className="col-span-2 font-mono text-slate-200 break-all">
              {data.dns.a.length > 0 ? data.dns.a.join(', ') : 'None published'}
            </dd>
          </div>
          <div className="grid grid-cols-3 gap-2 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">IPv6 (AAAA)</dt>
            <dd className="col-span-2 font-mono text-slate-200 break-all">
              {data.dns.aaaa.length > 0 ? data.dns.aaaa.join(', ') : 'None published'}
            </dd>
          </div>
          <div className="grid grid-cols-3 gap-2 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Nameservers (NS)</dt>
            <dd className="col-span-2 font-mono text-slate-200 break-all">
              {data.dns.ns.length > 0 ? data.dns.ns.join(', ') : 'None published'}
            </dd>
          </div>
          <div className="grid grid-cols-3 gap-2 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Mail Exchangers (MX)</dt>
            <dd className="col-span-2 font-mono text-slate-200 space-y-1">
              {data.dns.mx.length > 0
                ? data.dns.mx.map((m) => (
                    <div key={`${m.priority}-${m.exchange}`}>
                      [{m.priority}] {m.exchange}
                    </div>
                  ))
                : 'None published'}
            </dd>
          </div>
          <div className="grid grid-cols-3 gap-2 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">SPF Policy</dt>
            <dd className="col-span-2 font-mono text-slate-200 break-all">
              {data.dns.spfRecord || <span className="text-amber-400">Missing v=spf1 record</span>}
            </dd>
          </div>
          <div className="grid grid-cols-3 gap-2 py-1">
            <dt className="text-slate-400">DMARC Policy</dt>
            <dd className="col-span-2 font-mono text-slate-200 break-all">
              {data.dns.dmarcRecord || <span className="text-amber-400">Missing _dmarc record</span>}
            </dd>
          </div>
        </dl>
      </section>

      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-6">
        <div className="space-y-3">
          <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
            <h3 className="text-sm font-semibold text-slate-100">RDAP / WHOIS Registration</h3>
            <span className="text-xs font-mono text-slate-400">
              {data.rdap.available ? 'Available' : 'Unavailable'}
            </span>
          </div>
          {data.rdap.available ? (
            <dl className="space-y-2.5 text-xs">
              <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
                <dt className="text-slate-400">Registrar</dt>
                <dd className="text-slate-200 text-right">{data.rdap.registrar || 'Redacted / Undisclosed'}</dd>
              </div>
              <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
                <dt className="text-slate-400">Registered Date</dt>
                <dd className="font-mono text-slate-200">
                  {data.rdap.createdDate ? data.rdap.createdDate.slice(0, 10) : 'Unknown'}
                  {data.rdap.ageDays !== null ? ` (${data.rdap.ageDays}d old)` : ''}
                </dd>
              </div>
              <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
                <dt className="text-slate-400">Expiration Date</dt>
                <dd className="font-mono text-slate-200">
                  {data.rdap.expiryDate ? data.rdap.expiryDate.slice(0, 10) : 'Unknown'}
                </dd>
              </div>
              <div className="flex justify-between gap-4 py-1">
                <dt className="text-slate-400">EPP Statuses</dt>
                <dd className="font-mono text-slate-300 text-right">
                  {data.rdap.statuses.length > 0 ? data.rdap.statuses.join(', ') : 'None listed'}
                </dd>
              </div>
            </dl>
          ) : (
            <p className="text-xs text-slate-400">
              RDAP registry data was unavailable for this domain extension.
            </p>
          )}
        </div>

        <div className="space-y-3 pt-2 border-t border-[#1E2945]">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">SSL / TLS Certificate</h3>
            <span className="text-xs font-mono text-slate-400">
              {data.ssl.available ? data.ssl.protocol || 'TLS' : 'Unavailable'}
            </span>
          </div>
          {data.ssl.available ? (
            <dl className="space-y-2.5 text-xs">
              <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
                <dt className="text-slate-400">Subject CN</dt>
                <dd className="font-mono text-slate-200">{data.ssl.subjectCN || 'N/A'}</dd>
              </div>
              <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
                <dt className="text-slate-400">Issuer</dt>
                <dd className="text-slate-200 text-right">{data.ssl.issuer || 'Unknown'}</dd>
              </div>
              <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
                <dt className="text-slate-400">Validity Window</dt>
                <dd className="font-mono text-slate-200">
                  {data.ssl.validFrom?.slice(0, 10)} → {data.ssl.validTo?.slice(0, 10)} (
                  {data.ssl.daysRemaining}d left)
                </dd>
              </div>
              <div className="flex justify-between gap-4 py-1">
                <dt className="text-slate-400">SAN Entries</dt>
                <dd className="font-mono text-slate-300 text-right">
                  {data.ssl.sanCount} total ({data.ssl.sanSample.slice(0, 3).join(', ')})
                </dd>
              </div>
            </dl>
          ) : (
            <p className="text-xs text-slate-400">{data.ssl.error || 'TLS handshake failed on port 443.'}</p>
          )}
        </div>
      </section>

      {(data.ctLogs || (data.hostingSummary && data.hostingSummary.length > 0)) && (
        <section className="xl:col-span-2 bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-5">
          {data.ctLogs && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2945] pb-3">
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">
                    Certificate Transparency Logs (crt.sh)
                  </h3>
                  {data.ctLogs.note && (
                    <p className="text-xs text-slate-400 mt-0.5">{data.ctLogs.note}</p>
                  )}
                </div>
                <span className="text-xs font-mono tabular-nums text-slate-300">
                  {data.ctLogs.available
                    ? `${data.ctLogs.totalObserved} cert(s) · ${data.ctLogs.uniqueSubdomains.length} subdomain(s)`
                    : 'CT Unavailable'}
                </span>
              </div>

              {data.ctLogs.available && data.ctLogs.uniqueSubdomains.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                    Observed CT Subdomains
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {data.ctLogs.uniqueSubdomains.slice(0, 24).map((sub) => (
                      <span
                        key={sub}
                        className="px-2 py-0.5 bg-[#060913] border border-[#1E2945] rounded text-[11px] font-mono text-blue-300"
                      >
                        {sub}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {data.ctLogs.available && data.ctLogs.recentCertificates.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-[#060913] text-slate-400 border-b border-[#1E2945]">
                      <tr>
                        <th className="py-2 px-3 font-medium">Common Name</th>
                        <th className="py-2 px-3 font-medium">Issuer</th>
                        <th className="py-2 px-3 font-medium">Valid From</th>
                        <th className="py-2 px-3 font-medium">Valid Until</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E2945]">
                      {data.ctLogs.recentCertificates.slice(0, 8).map((c, idx) => (
                        <tr key={`${c.commonName}-${idx}`}>
                          <td className="py-2 px-3 font-mono text-slate-200">{c.commonName}</td>
                          <td className="py-2 px-3 text-slate-300 max-w-[260px] truncate">{c.issuerName}</td>
                          <td className="py-2 px-3 font-mono tabular-nums text-slate-400">
                            {c.notBefore ? c.notBefore.slice(0, 10) : 'N/A'}
                          </td>
                          <td className="py-2 px-3 font-mono tabular-nums text-slate-400">
                            {c.notAfter ? c.notAfter.slice(0, 10) : 'N/A'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {data.hostingSummary && data.hostingSummary.length > 0 && (
            <div className="space-y-3 pt-3 border-t border-[#1E2945]">
              <h3 className="text-sm font-semibold text-slate-100">Resolved Hosting Infrastructure</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {data.hostingSummary.map((host) => (
                  <div
                    key={host.ip}
                    className="bg-[#060913] border border-[#1E2945] rounded-lg p-3 text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between font-mono text-slate-100">
                      <span>{host.ip}</span>
                      <span className="text-blue-400">{host.asn || 'ASN unknown'}</span>
                    </div>
                    <div className="text-slate-300 truncate">{host.org || 'Organization undisclosed'}</div>
                    <div className="text-[11px] font-mono text-slate-400 tabular-nums flex items-center justify-between gap-2">
                      <span>
                        {[host.city, host.country].filter(Boolean).join(', ') || 'Location unknown'}
                        {typeof host.uncertaintyKm === 'number' ? ` · ±${host.uncertaintyKm} km` : ''}
                      </span>
                      {typeof host.latitude === 'number' && typeof host.longitude === 'number' && (
                        <a
                          href={`https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(
                            `${host.latitude},${host.longitude}`
                          )}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-blue-400 hover:text-blue-300 inline-flex items-center gap-1"
                        >
                          {host.latitude.toFixed(3)}, {host.longitude.toFixed(3)}
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}

function IpDetailsSection({ data }: { data: IpModuleData }) {
  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <h3 className="text-sm font-semibold text-slate-100">Network Ownership & Routing</h3>
          <span className="text-xs font-mono text-slate-400">IPv{data.version}</span>
        </div>
        <dl className="space-y-3 text-xs">
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Address Classification</dt>
            <dd className="text-slate-200 text-right">{data.classificationNote}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">ASN & Organization</dt>
            <dd className="font-mono text-slate-200 text-right">
              {[data.network.asn, data.network.org].filter(Boolean).join(' · ') || 'Unavailable'}
            </dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">ISP / Transit</dt>
            <dd className="text-slate-200 text-right">{data.network.isp || 'Unavailable'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Netblock / CIDR</dt>
            <dd className="font-mono text-slate-200 text-right">
              {[data.network.networkName, data.network.cidr].filter(Boolean).join(' · ') || 'Unavailable'}
            </dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">RDAP Abuse Contact</dt>
            <dd className="font-mono text-slate-200 text-right">{data.network.abuseContact || 'Not disclosed'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1">
            <dt className="text-slate-400">Reverse DNS (PTR)</dt>
            <dd className="font-mono text-slate-200 text-right">
              {data.reverseDns.length > 0 ? data.reverseDns.join(', ') : 'None published'}
            </dd>
          </div>
        </dl>
      </section>

      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <h3 className="text-sm font-semibold text-slate-100">Geolocation & Abuse Telemetry</h3>
          <span className="text-xs font-mono text-slate-400">
            {data.geolocation.available ? data.geolocation.countryCode || 'GEO' : 'N/A'}
          </span>
        </div>
        <dl className="space-y-3 text-xs">
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Location</dt>
            <dd className="text-slate-200 text-right">
              {data.geolocation.available
                ? [data.geolocation.city, data.geolocation.region, data.geolocation.country].filter(Boolean).join(', ')
                : 'Unavailable / Non-routable'}
            </dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Coordinates &amp; Uncertainty</dt>
            <dd className="font-mono text-slate-200 tabular-nums text-right">
              {data.geolocation.latitude !== null && data.geolocation.longitude !== null ? (
                <a
                  href={`https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(
                    `${data.geolocation.latitude},${data.geolocation.longitude}`
                  )}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-blue-400 hover:text-blue-300 inline-flex items-center gap-1"
                >
                  {data.geolocation.latitude.toFixed(4)}, {data.geolocation.longitude.toFixed(4)}
                  <ExternalLink className="w-3 h-3" />
                </a>
              ) : (
                'N/A'
              )}
              {typeof data.geolocation.uncertaintyKm === 'number'
                ? ` (±${data.geolocation.uncertaintyKm} km · ${data.geolocation.locationPrecision || 'approx'})`
                : ''}
            </dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Timezone</dt>
            <dd className="font-mono text-slate-200">{data.geolocation.timezone || 'N/A'}</dd>
          </div>
          {(data.network.rdapRegisteredAt || data.network.rdapUpdatedAt) && (
            <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
              <dt className="text-slate-400">RDAP Registration / Update</dt>
              <dd className="font-mono text-slate-200 tabular-nums text-right">
                {data.network.rdapRegisteredAt ? data.network.rdapRegisteredAt.slice(0, 10) : 'N/A'} /{' '}
                {data.network.rdapUpdatedAt ? data.network.rdapUpdatedAt.slice(0, 10) : 'N/A'}
              </dd>
            </div>
          )}
          <div className="flex justify-between gap-4 py-1">
            <dt className="text-slate-400">AbuseIPDB Confidence</dt>
            <dd className="font-mono text-slate-200 text-right">
              {data.reputation.abuseIpDbAvailable
                ? `${data.reputation.abuseConfidenceScore}% (${data.reputation.totalReports} reports)`
                : 'API key not configured on server'}
            </dd>
          </div>
        </dl>
      </section>
    </div>
  );
}

function UrlDetailsSection({ data }: { data: UrlModuleData }) {
  const sec = data.httpInspection.securityHeaders;
  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <h3 className="text-sm font-semibold text-slate-100">HTTP Inspection & Redirect Chain</h3>
          <span className="text-xs font-mono text-slate-400">
            {data.httpInspection.statusCode ? `HTTP ${data.httpInspection.statusCode}` : 'Unreachable'}
          </span>
        </div>
        <dl className="space-y-3 text-xs">
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Final Destination</dt>
            <dd className="font-mono text-slate-200 text-right break-all">{data.finalUrl || data.submittedUrl}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">TLS Verification</dt>
            <dd className="font-mono text-slate-200">
              {data.hostSslValid === true
                ? 'Valid Public Certificate'
                : data.hostSslValid === false
                ? 'Invalid / Untrusted TLS'
                : 'Not Applicable / Unchecked'}
            </dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Server Header</dt>
            <dd className="font-mono text-slate-200">{data.httpInspection.serverHeader || 'Not disclosed'}</dd>
          </div>
          <div className="py-1 border-b border-[#1E2945]/60 space-y-1.5">
            <dt className="text-slate-400">Security Headers</dt>
            <dd className="grid grid-cols-2 gap-2 font-mono text-[11px]">
              <span className={sec.strictTransportSecurity ? 'text-emerald-400' : 'text-slate-500'}>
                HSTS: {sec.strictTransportSecurity ? 'Present' : 'Absent'}
              </span>
              <span className={sec.contentSecurityPolicy ? 'text-emerald-400' : 'text-slate-500'}>
                CSP: {sec.contentSecurityPolicy ? 'Present' : 'Absent'}
              </span>
              <span className={sec.xFrameOptions ? 'text-emerald-400' : 'text-slate-500'}>
                X-Frame: {sec.xFrameOptions ? 'Present' : 'Absent'}
              </span>
              <span className={sec.xContentTypeOptions ? 'text-emerald-400' : 'text-slate-500'}>
                X-Content-Type: {sec.xContentTypeOptions ? 'Present' : 'Absent'}
              </span>
            </dd>
          </div>
          <div className="py-1 space-y-1">
            <dt className="text-slate-400">Redirect Trace ({data.httpInspection.redirectCount} hop(s))</dt>
            <dd className="font-mono text-[11px] text-slate-300 space-y-1 break-all">
              {data.httpInspection.redirectChain.map((hop, idx) => (
                <div key={`${idx}-${hop}`}>
                  {idx + 1}. {hop}
                </div>
              ))}
            </dd>
          </div>
        </dl>
      </section>

      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <h3 className="text-sm font-semibold text-slate-100">Phishing & Lexical Threat Signals</h3>
          <span className="text-xs font-mono text-slate-400">OpenPhish: {data.threatIntel.urlhausStatus}</span>
        </div>
        <dl className="space-y-3 text-xs">
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">OpenPhish Feed Status</dt>
            <dd
              className={`font-mono font-medium ${
                data.threatIntel.urlhausStatus === 'listed'
                  ? 'text-red-400'
                  : data.threatIntel.urlhausStatus === 'clean'
                  ? 'text-emerald-400'
                  : 'text-amber-400'
              }`}
            >
              {data.threatIntel.urlhausStatus === 'listed'
                ? `LISTED (${data.threatIntel.urlhausThreat})`
                : data.threatIntel.urlhausStatus === 'clean'
                ? 'Not Listed'
                : 'Feed Unavailable'}
            </dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">IP-Literal Hostname</dt>
            <dd className="font-mono text-slate-200">{data.lexicalSignals.usesIpLiteral ? 'Yes (Elevated Risk)' : 'No'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Punycode (xn--)</dt>
            <dd className="font-mono text-slate-200">{data.lexicalSignals.usesPunycode ? 'Yes (Check Homograph)' : 'No'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">URL Shortener</dt>
            <dd className="font-mono text-slate-200">{data.lexicalSignals.isShortener ? 'Yes' : 'No'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Subdomain Depth / Length</dt>
            <dd className="font-mono text-slate-200">
              {data.lexicalSignals.subdomainDepth} level(s) · {data.lexicalSignals.urlLength} chars
            </dd>
          </div>
          {data.httpInspection.pageTitle && (
            <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
              <dt className="text-slate-400">Observed Page Title</dt>
              <dd className="text-slate-200 text-right break-words max-w-[260px]">
                {data.httpInspection.pageTitle}
              </dd>
            </div>
          )}
          {data.httpInspection.contentSha256 && (
            <div className="py-1 border-b border-[#1E2945]/60 space-y-1">
              <dt className="text-slate-400">
                Bounded Body SHA-256 ({data.httpInspection.bytesInspected ?? 0} bytes)
              </dt>
              <dd className="font-mono text-[11px] text-blue-300 break-all">
                {data.httpInspection.contentSha256}
              </dd>
            </div>
          )}
          {data.waybackLookupUrl && isSafeHttpUrl(data.waybackLookupUrl) && (
            <div className="flex justify-between gap-4 py-1">
              <dt className="text-slate-400">Historical Archive</dt>
              <dd>
                <a
                  href={data.waybackLookupUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 underline underline-offset-2 font-mono text-[11px]"
                >
                  Open Wayback Calendar
                  <ExternalLink className="w-3 h-3" />
                </a>
              </dd>
            </div>
          )}
        </dl>
      </section>
    </div>
  );
}

function EmailDetailsSection({ data }: { data: EmailModuleData }) {
  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <h3 className="text-sm font-semibold text-slate-100">Address Classification & Hygiene</h3>
          <span className="text-xs font-mono text-slate-400">{data.domain}</span>
        </div>
        <dl className="space-y-3 text-xs">
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">RFC Syntax</dt>
            <dd className="font-mono text-emerald-400">{data.syntaxValid ? 'Valid' : 'Invalid'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Disposable Inbox Domain</dt>
            <dd className={`font-mono ${data.isDisposable ? 'text-red-400 font-medium' : 'text-emerald-400'}`}>
              {data.isDisposable ? `Yes (${data.disposableSource})` : 'No'}
            </dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Role-Based Prefix</dt>
            <dd className="font-mono text-slate-200">{data.isRoleAccount ? `Yes (${data.localPart})` : 'No'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Consumer Free Provider</dt>
            <dd className="font-mono text-slate-200">{data.isFreeProvider ? 'Yes' : 'No (Custom/Org Domain)'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1">
            <dt className="text-slate-400">Public Gravatar Hash</dt>
            <dd className="font-mono text-slate-200 text-right">
              {data.publicGravatar.checked
                ? data.publicGravatar.exists
                  ? 'Public Avatar Found'
                  : 'No Public Avatar'
                : 'Unavailable'}
            </dd>
          </div>
        </dl>
      </section>

      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <h3 className="text-sm font-semibold text-slate-100">Domain Mail Server Posture</h3>
          <span className="text-xs font-mono text-slate-400">
            {data.mailPosture.hasMx ? `${data.mailPosture.mxRecords.length} MX` : 'No MX'}
          </span>
        </div>
        <dl className="space-y-3 text-xs">
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">Inferred Mail Infrastructure</dt>
            <dd className="text-slate-200 text-right">{data.mailPosture.mailProviderGuess || 'None detected'}</dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">SPF Record</dt>
            <dd className="font-mono text-slate-200 text-right break-all">
              {data.mailPosture.spfPolicy || 'Missing'}
            </dd>
          </div>
          <div className="flex justify-between gap-4 py-1 border-b border-[#1E2945]/60">
            <dt className="text-slate-400">DMARC Record</dt>
            <dd className="font-mono text-slate-200 text-right break-all">
              {data.mailPosture.dmarcPolicy || 'Missing'}
            </dd>
          </div>
          <div className="py-1 space-y-1">
            <dt className="text-slate-400">MX Hosts</dt>
            <dd className="font-mono text-slate-300 space-y-1">
              {data.mailPosture.mxRecords.length > 0
                ? data.mailPosture.mxRecords.map((m) => (
                    <div key={`${m.priority}-${m.exchange}`}>
                      [{m.priority}] {m.exchange}
                    </div>
                  ))
                : 'No MX records published'}
            </dd>
          </div>
        </dl>
      </section>

      {(data.ownershipVsValidityNote || data.domainPostureSummary) && (
        <section className="xl:col-span-2 bg-[#060913] border border-[#1E2945] rounded-xl p-4 space-y-2 text-xs">
          {data.domainPostureSummary && (
            <div className="text-slate-200">
              <span className="font-semibold text-blue-300">Domain Posture Summary:</span>{' '}
              {data.domainPostureSummary}
            </div>
          )}
          {data.ownershipVsValidityNote && (
            <div className="text-amber-200/90 leading-relaxed">
              <span className="font-semibold text-amber-300">Ownership Verification Notice:</span>{' '}
              {data.ownershipVsValidityNote}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

function UsernameDetailsSection({ data }: { data: UsernameModuleData }) {
  const [filter, setFilter] = useState<'all' | 'found' | 'not_found' | 'restricted' | 'unverified' | 'error'>('all');

  const normalizeStatus = (s: string): 'found' | 'not_found' | 'restricted' | 'unverified' | 'error' => {
    if (s === 'found') return 'found';
    if (s === 'not_found') return 'not_found';
    if (s === 'restricted') return 'restricted';
    if (s === 'error') return 'error';
    return 'unverified';
  };

  const restrictedCount = data.platforms.filter((p) => normalizeStatus(p.status) === 'restricted').length;
  const unverifiedCount = data.platforms.filter((p) => normalizeStatus(p.status) === 'unverified').length;
  const errorCount = data.platforms.filter((p) => normalizeStatus(p.status) === 'error').length;

  const filtered = data.platforms.filter((p) =>
    filter === 'all' ? true : normalizeStatus(p.status) === filter
  );

  return (
    <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-[#1E2945] pb-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            Multi-Platform Discovery for <span className="font-mono text-blue-300">@{data.normalizedUsername}</span>
          </h3>
          <p className="text-xs text-slate-400 mt-0.5 tabular-nums">
            {data.foundCount} found · {data.notFoundCount} not found · {restrictedCount} restricted · {unverifiedCount} unverified · {errorCount} error
            {' '}across {data.totalChecked} platforms
          </p>
          {(data.providers_used || data.search_scope || data.duration_ms !== undefined) && (
            <div className="text-[11px] font-mono text-slate-500 mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5">
              {data.providers_used && data.providers_used.length > 0 && (
                <span>Engines: {data.providers_used.join(' + ')}</span>
              )}
              {data.search_scope && (
                <span>· Scope: {data.search_scope.toUpperCase()}</span>
              )}
              {data.duration_ms !== undefined && (
                <span className="tabular-nums">· {(data.duration_ms / 1000).toFixed(1)}s</span>
              )}
              {data.cached && <span className="text-blue-400">· Cache Hit</span>}
            </div>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#060913] border border-[#1E2945] rounded-lg self-start">
          {(['all', 'found', 'not_found', 'restricted', 'unverified', 'error'] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setFilter(tab)}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                filter === tab ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab === 'all'
                ? `All (${data.totalChecked})`
                : tab === 'found'
                ? `Found (${data.foundCount})`
                : tab === 'not_found'
                ? `Not Found (${data.notFoundCount})`
                : tab === 'restricted'
                ? `Restricted (${restrictedCount})`
                : tab === 'unverified'
                ? `Unverified (${unverifiedCount})`
                : `Error (${errorCount})`}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="text-xs text-slate-400 bg-[#060913] border border-[#1E2945] rounded-lg p-6 text-center">
          No platforms match the selected status filter.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
          {filtered.map((item) => {
            const normStatus = normalizeStatus(item.status);
            const rawUrl = item.profile_url || item.profileUrl;
            const safeUrl = isSafeHttpUrl(rawUrl) ? rawUrl : '#';
            const pid = item.platformId || item.platform.toLowerCase().replace(/[^a-z0-9]/g, '');
            const profileData = item.public_profile_data;
            const displayName = profileData?.display_name || item.displayName;
            const bio = profileData?.bio || item.bio;
            const avatarUrl = profileData?.avatar_url || item.avatarUrl;
            const location = profileData?.location;
            const createdAt = profileData?.created_at || item.createdAt;
            const websiteLinks = (profileData?.website_links && profileData.website_links.length > 0
              ? profileData.website_links
              : item.extractedLinks || []
            ).filter((link) => isSafeHttpUrl(link));
            const metadataRows = profileData?.metadata || [];
            const unavailableFields = profileData?.unavailable_fields || [];
            const verificationMethod = item.verification_method || item.method;

            return (
              <div
                key={`${pid}-${item.platform}`}
                className={`bg-[#060913] border rounded-lg p-4 flex flex-col justify-between gap-3 ${
                  normStatus === 'found'
                    ? 'border-emerald-500/35'
                    : normStatus === 'error'
                    ? 'border-red-500/35'
                    : normStatus === 'restricted'
                    ? 'border-amber-500/35'
                    : 'border-[#1E2945]'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <ProfileAvatar
                      avatarUrl={normStatus === 'found' ? avatarUrl : null}
                      platformId={pid}
                      platformName={item.platform}
                    />
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-slate-100 truncate">{item.platform}</div>
                      <div className="text-xs font-mono text-slate-400 truncate">
                        @{item.username || item.searchedUsername || data.normalizedUsername} · {item.category}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 text-xs font-mono shrink-0">
                    {normStatus === 'found' ? (
                      <>
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                        <span className="text-emerald-400 font-semibold">FOUND</span>
                      </>
                    ) : normStatus === 'not_found' ? (
                      <>
                        <XCircle className="w-3.5 h-3.5 text-slate-500" />
                        <span className="text-slate-400 font-medium">NOT FOUND</span>
                      </>
                    ) : normStatus === 'restricted' ? (
                      <>
                        <Lock className="w-3.5 h-3.5 text-amber-400" />
                        <span className="text-amber-300 font-medium">RESTRICTED</span>
                      </>
                    ) : normStatus === 'error' ? (
                      <>
                        <AlertTriangle className="w-3.5 h-3.5 text-red-400" />
                        <span className="text-red-400 font-medium">ERROR</span>
                      </>
                    ) : (
                      <>
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                        <span className="text-amber-400 font-medium">UNVERIFIED</span>
                      </>
                    )}
                  </div>
                </div>

                <div className="space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-slate-400">
                    <span className="truncate">
                      URL:{' '}
                      {safeUrl !== '#' && normStatus === 'found' ? (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-blue-400 hover:text-blue-300 underline underline-offset-2"
                        >
                          {rawUrl}
                        </a>
                      ) : (
                        <span className="text-slate-400">{rawUrl}</span>
                      )}
                    </span>
                  </div>

                  {normStatus === 'found' && (
                    <div className="space-y-1.5 text-slate-300 pt-0.5">
                      {(displayName || location || createdAt) && (
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs">
                          {displayName && (
                            <span>
                              Display Name: <span className="text-slate-100 font-medium">{displayName}</span>
                            </span>
                          )}
                          {location && <span className="text-slate-400">Location: {location}</span>}
                          {createdAt && (
                            <span className="text-slate-500 font-mono text-[11px]">
                              Since {String(createdAt).slice(0, 10)}
                            </span>
                          )}
                        </div>
                      )}

                      {item.publicMetrics && <div className="font-mono text-slate-400">{item.publicMetrics}</div>}
                      {bio && <p className="text-slate-300 line-clamp-3 leading-relaxed">{bio}</p>}

                      {metadataRows.length > 0 && (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-1 pt-0.5 text-[11px] font-mono text-slate-400">
                          {metadataRows.slice(0, 6).map((m, idx) => (
                            <div key={`${m.label}-${idx}`} className="truncate">
                              <span className="text-slate-500">{m.label}:</span> {m.value}
                            </div>
                          ))}
                        </div>
                      )}

                      {websiteLinks.length > 0 && (
                        <div className="text-[11px] font-mono text-purple-300 break-all space-y-0.5">
                          <span className="text-slate-400">Public Link(s): </span>
                          {websiteLinks.map((link, idx) => (
                            <React.Fragment key={link}>
                              {idx > 0 && ', '}
                              <a
                                href={link}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-purple-300 hover:text-purple-200 underline underline-offset-2"
                              >
                                {link}
                              </a>
                            </React.Fragment>
                          ))}
                        </div>
                      )}

                      {unavailableFields.length > 0 && (
                        <div className="text-[11px] font-mono text-slate-500">
                          Unavailable public fields: {unavailableFields.join(', ')}
                        </div>
                      )}
                    </div>
                  )}

                  {item.error_message && normStatus !== 'found' && normStatus !== 'not_found' && (
                    <div className="text-[11px] font-mono text-amber-300/90 bg-amber-950/20 border border-amber-500/20 rounded px-2.5 py-1.5">
                      {item.error_message}
                    </div>
                  )}

                  <details className="text-[11px] text-slate-400 leading-relaxed bg-[#0E1528]/80 border border-[#1E2945]/70 rounded px-2.5 py-1.5">
                    <summary className="cursor-pointer select-none text-slate-300 font-medium">
                      Evidence &amp; Verification Method{' '}
                      <span className="font-mono text-slate-500">({verificationMethod})</span>
                    </summary>
                    <div className="mt-1.5 pt-1.5 border-t border-[#1E2945]/60 space-y-1">
                      <div>
                        <span className="text-slate-300 font-medium">Evidence:</span> {item.evidence || item.note}
                      </div>
                      {item.provider && (
                        <div className="font-mono text-slate-500">
                          Engine: {item.provider} · Method: {verificationMethod}
                        </div>
                      )}
                    </div>
                  </details>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#1E2945]/70 text-[11px] font-mono text-slate-500">
                  <span>
                    HTTP {item.httpStatus ?? 'N/A'} · {item.latencyMs ?? 0}ms · {item.attempts ?? 1} try
                  </span>
                  <span className="tabular-nums">
                    {new Date(item.checked_at || item.checkedAt).toLocaleTimeString()}
                  </span>
                  {normStatus === 'found' && safeUrl !== '#' && (
                    <a
                      href={safeUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 transition-colors font-sans font-medium text-xs"
                    >
                      Open Profile
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

export function InvestigationReportView({
  result,
  isAuthenticated,
  isSaved,
  isSaving,
  onSaveToHistory,
  onSignInRequest,
}: InvestigationReportViewProps) {
  return (
    <div className="space-y-6">
      <DataModeNotice mode={result.dataMode} />

      {/* Top Correlation Summary Card */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="flex items-start sm:items-center gap-5 min-w-0">
            <RiskScoreGauge score={result.riskScore} level={result.riskLevel} />
            <div className="space-y-2 min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span className="font-mono text-slate-300">{result.targetType.toUpperCase()}</span>
                <span aria-hidden="true">·</span>
                <span className={`font-semibold ${getRiskColorClass(result.riskLevel)}`}>
                  {result.riskLevel.toUpperCase()} RISK
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">Confidence: {result.confidenceScore}%</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {new Date(result.executedAt).toLocaleString()}
                </span>
              </div>

              <h2 className="text-xl font-semibold text-slate-100 font-mono break-all">
                {result.normalizedTarget}
              </h2>

              <p className="text-sm text-slate-300 leading-relaxed max-w-3xl">{result.summary}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            {isAuthenticated ? (
              <button
                type="button"
                onClick={onSaveToHistory}
                disabled={isSaved || isSaving}
                className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${
                  isSaved
                    ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300 cursor-default'
                    : 'bg-[#131C33] border-[#2B3B63] hover:border-blue-500 text-slate-100'
                }`}
              >
                {isSaved ? (
                  <>
                    <BookmarkCheck className="w-4 h-4 text-emerald-400" />
                    Saved to History
                  </>
                ) : (
                  <>
                    <BookmarkPlus className="w-4 h-4 text-blue-400" />
                    {isSaving ? 'Saving...' : 'Save Investigation'}
                  </>
                )}
              </button>
            ) : (
              <button
                type="button"
                onClick={onSignInRequest}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-[#131C33] border border-[#2B3B63] hover:border-blue-500 text-slate-200 transition-colors whitespace-nowrap"
              >
                <Lock className="w-3.5 h-3.5 text-purple-400" />
                Sign In to Save History
              </button>
            )}

            <button
              type="button"
              onClick={() => exportInvestigationPdf(result)}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors whitespace-nowrap"
            >
              <Download className="w-4 h-4" />
              Export PDF Report
            </button>
          </div>
        </div>
      </section>

      {/* Module Specific Forensic Panels */}
      {result.module.type === 'domain' && <DomainDetailsSection data={result.module.data} />}
      {result.module.type === 'ip' && <IpDetailsSection data={result.module.data} />}
      {result.module.type === 'url' && <UrlDetailsSection data={result.module.data} />}
      {result.module.type === 'email' && <EmailDetailsSection data={result.module.data} />}
      {result.module.type === 'username' && <UsernameDetailsSection data={result.module.data} />}

      {/* Correlated Indicators & Source Provenance */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
            <h3 className="text-sm font-semibold text-slate-100">Correlated Intelligence Indicators</h3>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {result.indicators.length} finding(s)
            </span>
          </div>

          {result.indicators.length === 0 ? (
            <div className="flex items-center gap-3 text-xs text-emerald-300 bg-emerald-950/20 border border-emerald-500/25 rounded-lg p-4">
              <ShieldCheck className="w-5 h-5 shrink-0" />
              <span>No suspicious indicators were triggered across the evaluated public data sources.</span>
            </div>
          ) : (
            <div className="divide-y divide-[#1E2945]">
              {result.indicators.map((ind) => (
                <div key={ind.id} className="py-3 first:pt-0 last:pb-0 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
                      <ShieldAlert className={`w-4 h-4 shrink-0 ${getRiskColorClass(ind.severity)}`} />
                      <span>{ind.title}</span>
                    </div>
                    <span className={`text-xs font-mono tabular-nums ${getRiskColorClass(ind.severity)}`}>
                      {ind.severity.toUpperCase()} (+{ind.scoreImpact})
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{ind.description}</p>
                  <div className="text-[11px] font-mono text-slate-400">
                    Evidence: {ind.evidence} · Source: {ind.source}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
            <h3 className="text-sm font-semibold text-slate-100">Data Source References & Provenance</h3>
            <span className="text-xs font-mono tabular-nums text-slate-400">{result.sources.length} source(s)</span>
          </div>

          <div className="divide-y divide-[#1E2945]">
            {result.sources.map((src, idx) => (
              <div key={`${src.name}-${idx}`} className="py-2.5 first:pt-0 last:pb-0 space-y-1">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-slate-200">{src.name}</span>
                  <div className="flex items-center gap-2 font-mono shrink-0">
                    {typeof src.latencyMs === 'number' && (
                      <span className="text-slate-500 tabular-nums">{src.latencyMs}ms</span>
                    )}
                    <span
                      className={
                        src.status === 'live'
                          ? 'text-emerald-400'
                          : src.status === 'unavailable'
                          ? 'text-amber-400'
                          : 'text-slate-400'
                      }
                    >
                      {src.status.toUpperCase()}
                    </span>
                  </div>
                </div>
                <p className="text-xs text-slate-400">{src.note}</p>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Responsible-Use Disclaimer */}
      <footer className="text-xs text-slate-400 bg-[#0E1528]/60 border border-[#1E2945] rounded-xl px-4 py-3 leading-relaxed">
        {result.disclaimer}
      </footer>
    </div>
  );
}
