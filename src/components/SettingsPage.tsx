import React, { useState } from 'react';
import type { User } from 'firebase/auth';
import { CheckCircle2, Lock, Save, ShieldCheck, Sliders } from 'lucide-react';
import {
  DEFAULT_ANALYST_SETTINGS,
  saveAnalystSettings,
} from '../lib/workspaceRepo';
import type { AnalystSettings } from '../types/osint';

interface SettingsPageProps {
  user: User | null;
  settings: AnalystSettings;
  onUpdateSettings: (next: AnalystSettings) => void;
  onSignIn: () => void;
}

export function SettingsPage({
  user,
  settings,
  onUpdateSettings,
  onSignIn,
}: SettingsPageProps) {
  const [draft, setDraft] = useState<AnalystSettings>(settings);
  const [savedBanner, setSavedBanner] = useState(false);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    saveAnalystSettings(draft);
    onUpdateSettings(draft);
    setSavedBanner(true);
    window.setTimeout(() => setSavedBanner(false), 2500);
  };

  const handleReset = () => {
    setDraft(DEFAULT_ANALYST_SETTINGS);
    saveAnalystSettings(DEFAULT_ANALYST_SETTINGS);
    onUpdateSettings(DEFAULT_ANALYST_SETTINGS);
    setSavedBanner(true);
    window.setTimeout(() => setSavedBanner(false), 2500);
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-2">
        <h1 className="text-xl font-semibold text-slate-100">Analyst Workspace Settings &amp; Governance</h1>
        <p className="text-xs text-slate-400">
          Configure investigation defaults, verify authentication posture, and inspect responsible-OSINT guardrails.
          External threat intelligence keys remain strictly server-side environment secrets.
        </p>
      </section>

      {/* Account & RBAC Status */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-blue-400" />
            <h2 className="text-sm font-semibold text-slate-100">Account &amp; Role Posture</h2>
          </div>
          <span className="font-mono text-xs text-slate-400">
            {user ? 'AUTHENTICATED ANALYST' : 'GUEST LOOKUP SESSION'}
          </span>
        </div>

        {user ? (
          <dl className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
              <dt className="text-slate-400">Display Name</dt>
              <dd className="text-slate-100 font-medium mt-1">{user.displayName || 'OSINTX Analyst'}</dd>
            </div>
            <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
              <dt className="text-slate-400">Email</dt>
              <dd className="font-mono text-slate-200 mt-1 truncate">{user.email}</dd>
            </div>
            <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
              <dt className="text-slate-400">Firestore Scope</dt>
              <dd className="font-mono text-emerald-400 mt-1">Owner-Scoped (RBAC)</dd>
            </div>
          </dl>
        ) : (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-[#060913] border border-[#1E2945] rounded-lg p-4 text-xs">
            <p className="text-slate-300">
              You are running in guest mode. Ad-hoc OSINT module lookups are enabled, while persistent Cases,
              Evidence overrides, and Monitoring Diff Checks require Google Sign-In.
            </p>
            <button
              type="button"
              onClick={onSignIn}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-medium whitespace-nowrap shrink-0"
            >
              Sign In with Google
            </button>
          </div>
        )}
      </section>

      {/* Analyst Defaults */}
      <form onSubmit={handleSave} className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-5">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <div className="flex items-center gap-2">
            <Sliders className="w-4 h-4 text-purple-400" />
            <h2 className="text-sm font-semibold text-slate-100">Investigation Preferences</h2>
          </div>
          {savedBanner && (
            <span className="inline-flex items-center gap-1.5 text-xs text-emerald-400 font-medium">
              <CheckCircle2 className="w-3.5 h-3.5" />
              Preferences saved
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="space-y-1.5">
            <label htmlFor="pref-username-scope" className="block text-slate-300 font-medium">
              Default Username Discovery Scope
            </label>
            <select
              id="pref-username-scope"
              value={draft.defaultUsernameScope}
              onChange={(e) =>
                setDraft((p) => ({
                  ...p,
                  defaultUsernameScope: e.target.value === 'expanded' ? 'expanded' : 'standard',
                }))
              }
              className="w-full h-9 px-3 bg-[#060913] border border-[#243254] rounded-lg text-slate-100"
            >
              <option value="standard">Standard (High-Priority Platforms)</option>
              <option value="expanded">Expanded (Broader Maigret/Sherlock Sweep)</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="pref-monitor-interval" className="block text-slate-300 font-medium">
              Default Monitor Interval (Minutes)
            </label>
            <input
              id="pref-monitor-interval"
              type="number"
              min={5}
              max={10080}
              value={draft.defaultMonitorIntervalMinutes}
              onChange={(e) =>
                setDraft((p) => ({
                  ...p,
                  defaultMonitorIntervalMinutes: Math.max(5, Math.min(10080, Number(e.target.value) || 60)),
                }))
              }
              className="w-full h-9 px-3 bg-[#060913] border border-[#243254] rounded-lg font-mono text-slate-100"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="pref-retention-days" className="block text-slate-300 font-medium">
              Advisory Case Retention Window (Days)
            </label>
            <input
              id="pref-retention-days"
              type="number"
              min={7}
              max={365}
              value={draft.retentionDays}
              onChange={(e) =>
                setDraft((p) => ({
                  ...p,
                  retentionDays: Math.max(7, Math.min(365, Number(e.target.value) || 90)),
                }))
              }
              className="w-full h-9 px-3 bg-[#060913] border border-[#243254] rounded-lg font-mono text-slate-100"
            />
          </div>

          <div className="flex items-center gap-3 pt-5">
            <input
              id="pref-strict-resolution"
              type="checkbox"
              checked={draft.strictEvidenceConfirmation}
              onChange={(e) =>
                setDraft((p) => ({ ...p, strictEvidenceConfirmation: e.target.checked }))
              }
              className="accent-blue-500"
            />
            <label htmlFor="pref-strict-resolution" className="text-slate-200 cursor-pointer">
              Require corroborating evidence before entity merge (recommended)
            </label>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-[#1E2945]">
          <button
            type="submit"
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors"
          >
            <Save className="w-3.5 h-3.5" />
            Save Preferences
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="px-4 py-2 text-xs font-medium rounded-lg border border-[#243254] hover:border-slate-500 text-slate-300 transition-colors"
          >
            Reset Defaults
          </button>
        </div>
      </form>

      {/* Responsible OSINT Policy */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-3 text-xs text-slate-300 leading-relaxed">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          <span>Security, SSRF &amp; Ethical OSINT Architecture</span>
        </div>
        <ul className="list-disc pl-5 space-y-1.5 text-slate-400">
          <li>All outbound server lookups block loopback, private RFC1918/ULA, link-local, and metadata IP ranges.</li>
          <li>Python discovery subprocesses execute without a shell (`shell: false`) with strict regex sanitization.</li>
          <li>No credential dump harvesting, private login scraping, intrusive port scanning, or fabricated OSINT telemetry.</li>
          <li>API secrets (`GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`) remain strictly server-side.</li>
        </ul>
      </section>
    </div>
  );
}
