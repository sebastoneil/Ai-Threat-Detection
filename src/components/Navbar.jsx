import React from 'react';
import { Shield, Radio, FileText, FolderKanban, Eye, EyeOff, Sparkles, AlertTriangle } from 'lucide-react';

export function Navbar({
  onSelectScenario,
  scenarios,
  selectedScenarioId,
  piiMasking,
  setPiiMasking,
  onOpenDocket,
  onOpenCaseManager,
  onOpenSettings,
  isAnalyzing
}) {
  return (
    <header className="glass-panel" style={{
      margin: '16px 20px',
      padding: '12px 24px',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      flexWrap: 'wrap',
      gap: '16px',
      position: 'sticky',
      top: '16px',
      zIndex: 1000,
      borderBottom: '1px solid rgba(0, 240, 255, 0.2)'
    }}>
      {/* Brand & Identity */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
        <div style={{
          width: '42px',
          height: '42px',
          borderRadius: '10px',
          background: 'linear-gradient(135deg, rgba(0, 240, 255, 0.2) 0%, rgba(179, 136, 255, 0.2) 100%)',
          border: '1px solid rgba(0, 240, 255, 0.4)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          boxShadow: '0 0 15px rgba(0, 240, 255, 0.3)'
        }}>
          <Shield size={24} color="#00f0ff" />
        </div>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <h1 style={{
              fontSize: '1.25rem',
              fontWeight: 800,
              letterSpacing: '-0.02em',
              background: 'linear-gradient(90deg, #ffffff 0%, #00f0ff 100%)',
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
              margin: 0
            }}>
              AegisMail Forensic AI
            </h1>
            <span className="badge badge-cyan" style={{ fontSize: '0.68rem', padding: '2px 8px' }}>
              v4.2 SOC
            </span>
          </div>
          <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', margin: 0 }}>
            Threat Detection, Multi-Hop GeoTrace & Attribution Engine
          </p>
        </div>
      </div>

      {/* System Status Indicators */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '18px' }} className="no-print">
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
          <span style={{
            width: '8px',
            height: '8px',
            borderRadius: '50%',
            background: isAnalyzing ? 'var(--accent-amber)' : 'var(--accent-green)',
            boxShadow: isAnalyzing ? 'var(--accent-amber-glow)' : 'var(--accent-green-glow)',
            display: 'inline-block'
          }} className={isAnalyzing ? 'pulse-animation' : ''} />
          <span className="font-mono">
            {isAnalyzing ? 'SCANNING THREAT...' : 'FORENSIC CORES ACTIVE'}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
          <Radio size={14} color="#00f0ff" />
          <span className="font-mono">GEO-DB: v2026.9</span>
        </div>
      </div>

      {/* Global Action Toolbar */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }} className="no-print">
        {/* PII Redaction Toggle */}
        <button
          onClick={() => setPiiMasking(!piiMasking)}
          className={`cyber-btn ${piiMasking ? 'cyber-btn-outline' : 'cyber-btn-secondary'}`}
          title={piiMasking ? "PII Redaction is ENABLED (Privacy Shield Active)" : "Click to redact sensitive PII before sharing"}
          style={{ fontSize: '0.78rem', padding: '7px 12px' }}
        >
          {piiMasking ? <EyeOff size={15} color="#00f0ff" /> : <Eye size={15} />}
          <span>{piiMasking ? 'Privacy Shield: ON' : 'Privacy Shield: OFF'}</span>
        </button>

        {/* Case Management */}
        <button
          onClick={onOpenCaseManager}
          className="cyber-btn cyber-btn-secondary"
          style={{ fontSize: '0.78rem', padding: '7px 12px' }}
          title="Open Incident Case Manager & Campaign Clustering"
        >
          <FolderKanban size={15} color="#b388ff" />
          <span>Case Files</span>
        </button>

        {/* Court-Admissible Forensic Docket */}
        <button
          onClick={onOpenDocket}
          className="cyber-btn cyber-btn-outline"
          style={{ fontSize: '0.78rem', padding: '7px 12px' }}
          title="Export Court-Admissible Forensic Docket with SHA-256 Seal"
        >
          <FileText size={15} />
          <span>Forensic Docket</span>
        </button>

        {/* Settings / AI Key */}
        <button
          onClick={onOpenSettings}
          className="cyber-btn cyber-btn-secondary"
          style={{ fontSize: '0.78rem', padding: '7px 10px' }}
          title="Settings & Gemini AI Configuration"
        >
          <Sparkles size={15} color="#ffaa00" />
        </button>
      </div>
    </header>
  );
}
