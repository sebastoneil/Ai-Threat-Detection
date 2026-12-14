import React, { useState } from 'react';
import { Globe, FileCode, Copy, Check, ShieldAlert, AlertTriangle, CheckCircle } from 'lucide-react';

export function DomainAndHeadersView({ domainAnalysis, parsedEmail, piiMasking }) {
  const [copied, setCopied] = useState(false);
  const [showFullHeaders, setShowFullHeaders] = useState(false);

  if (!domainAnalysis || !parsedEmail) return null;

  const handleCopyHeaders = () => {
    navigator.clipboard.writeText(parsedEmail.headersText || '');
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '16px' }}>
      {/* Domain Intelligence Card */}
      <div className="glass-panel" style={{ padding: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '14px' }}>
          <div style={{
            width: '32px',
            height: '32px',
            borderRadius: '8px',
            background: 'rgba(0, 240, 255, 0.12)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <Globe size={18} color="#00f0ff" />
          </div>
          <div>
            <h3 style={{ fontSize: '1rem', fontWeight: 700, margin: 0, color: '#fff' }}>
              Domain Intelligence & WHOIS Analysis
            </h3>
            <span style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
              Registrar age, DNS reputation, and typosquatting detection
            </span>
          </div>
        </div>

        {/* Domain Overview Table */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.65)',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-md)',
          padding: '12px 14px',
          marginBottom: '14px',
          fontSize: '0.8rem'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
            <span style={{ color: 'var(--text-muted)' }}>Evaluated Domain:</span>
            <span className="font-mono" style={{ fontWeight: 700, color: '#00f0ff' }}>{domainAnalysis.domain}</span>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
            <span style={{ color: 'var(--text-muted)' }}>Domain Age:</span>
            <span style={{
              fontWeight: 600,
              color: domainAnalysis.domainAgeDays < 30 ? 'var(--accent-red)' : 'var(--accent-green)'
            }}>
              {domainAnalysis.domainAgeDays} days old ({domainAnalysis.creationDate})
            </span>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
            <span style={{ color: 'var(--text-muted)' }}>Registrar:</span>
            <span style={{ color: '#fff' }}>{domainAnalysis.registrar}</span>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0' }}>
            <span style={{ color: 'var(--text-muted)' }}>Typosquat Status:</span>
            <span style={{
              fontWeight: 700,
              color: domainAnalysis.isTyposquat ? 'var(--accent-red)' : 'var(--accent-green)'
            }}>
              {domainAnalysis.isTyposquat ? `IMPERSONATES ${domainAnalysis.impersonatedBrand?.toUpperCase()}` : 'BENIGN'}
            </span>
          </div>
        </div>

        {/* Domain Flags */}
        <div>
          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', textTransform: 'uppercase', fontWeight: 600, display: 'block', marginBottom: '6px' }}>
            Domain Forensic Observations:
          </span>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {domainAnalysis.flags.map((flag, idx) => (
              <div key={`flag-${idx}`} style={{
                fontSize: '0.75rem',
                color: flag.includes('Legitimate') ? 'var(--accent-green)' : 'var(--accent-amber)',
                display: 'flex',
                alignItems: 'flex-start',
                gap: '6px'
              }}>
                {flag.includes('Legitimate') ? <CheckCircle size={14} style={{ marginTop: '2px', flexShrink: 0 }} /> : <AlertTriangle size={14} style={{ marginTop: '2px', flexShrink: 0 }} />}
                <span>{flag}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* RFC 5322 Headers Inspector Card */}
      <div className="glass-panel" style={{ padding: '20px' }}>
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          marginBottom: '14px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div style={{
              width: '32px',
              height: '32px',
              borderRadius: '8px',
              background: 'rgba(179, 136, 255, 0.12)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center'
            }}>
              <FileCode size={18} color="#b388ff" />
            </div>
            <div>
              <h3 style={{ fontSize: '1rem', fontWeight: 700, margin: 0, color: '#fff' }}>
                RFC 5322 Raw Header Audit
              </h3>
              <span style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                Immutable email transmission metadata
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              onClick={handleCopyHeaders}
              className="cyber-btn cyber-btn-secondary"
              style={{ fontSize: '0.72rem', padding: '5px 10px' }}
              title="Copy headers to clipboard"
            >
              {copied ? <Check size={13} color="var(--accent-green)" /> : <Copy size={13} />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
            <button
              onClick={() => setShowFullHeaders(!showFullHeaders)}
              className="cyber-btn cyber-btn-secondary"
              style={{ fontSize: '0.72rem', padding: '5px 10px' }}
            >
              {showFullHeaders ? 'Compact' : 'Expand All'}
            </button>
          </div>
        </div>

        {/* Monospace Header Terminal Box */}
        <div style={{
          background: '#070b13',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-md)',
          padding: '12px',
          maxHeight: showFullHeaders ? '500px' : '230px',
          overflowY: 'auto',
          fontFamily: 'var(--font-mono)',
          fontSize: '0.72rem',
          lineHeight: 1.5,
          color: '#cbd5e1'
        }}>
          {parsedEmail.headersText ? (
            parsedEmail.headersText.split(/\r?\n/).map((line, idx) => {
              const colonIndex = line.indexOf(':');
              if (colonIndex > 0 && !line.startsWith(' ') && !line.startsWith('\t')) {
                const headerKey = line.substring(0, colonIndex);
                const headerVal = line.substring(colonIndex + 1);
                const isImportant = ['from', 'reply-to', 'return-path', 'subject', 'authentication-results', 'received-spf'].includes(headerKey.toLowerCase());
                return (
                  <div key={`header-line-${idx}`} style={{ marginBottom: '2px' }}>
                    <span style={{ color: isImportant ? 'var(--accent-cyan)' : '#94a3b8', fontWeight: isImportant ? 700 : 500 }}>
                      {headerKey}:
                    </span>
                    <span style={{ color: isImportant ? '#ffffff' : '#94a3b8' }}>
                      {headerVal}
                    </span>
                  </div>
                );
              }
              return (
                <div key={`header-line-${idx}`} style={{ color: '#64748b', paddingLeft: '14px' }}>
                  {line}
                </div>
              );
            })
          ) : (
            <span style={{ color: 'var(--text-muted)' }}>No headers available to display.</span>
          )}
        </div>
      </div>
    </div>
  );
}
