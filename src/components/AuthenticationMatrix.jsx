import React from 'react';
import { CheckCircle2, XCircle, AlertCircle, HelpCircle, Shield, Split, FileCheck } from 'lucide-react';

export function AuthenticationMatrix({ authAnalysis, parsedEmail, piiMasking }) {
  if (!authAnalysis || !parsedEmail) return null;

  const { spf, dkim, dmarc, domainAlignment, authTrustScore } = authAnalysis;
  const { from, returnPath, replyTo, anomalies = [] } = parsedEmail;

  // Masking helper
  const maskEmail = (str) => {
    if (!piiMasking || !str || !str.includes('@')) return str;
    const [user, domain] = str.split('@');
    return `${user.slice(0, 2)}***@${domain}`;
  };

  const getStatusBadge = (status) => {
    switch (status?.toLowerCase()) {
      case 'pass':
        return <span className="badge badge-green"><CheckCircle2 size={12} /> PASS</span>;
      case 'fail':
        return <span className="badge badge-red"><XCircle size={12} /> FAIL</span>;
      case 'softfail':
        return <span className="badge badge-amber"><AlertCircle size={12} /> SOFTFAIL</span>;
      case 'neutral':
        return <span className="badge badge-amber"><HelpCircle size={12} /> NEUTRAL</span>;
      default:
        return <span className="badge" style={{ background: 'rgba(255,255,255,0.08)', color: '#94a3b8' }}>NONE / MISSING</span>;
    }
  };

  return (
    <div className="glass-panel" style={{ padding: '20px' }}>
      {/* Title */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '12px',
        marginBottom: '16px'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div style={{
            width: '32px',
            height: '32px',
            borderRadius: '8px',
            background: 'rgba(0, 230, 118, 0.12)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <Shield size={18} color="#00e676" />
          </div>
          <div>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#fff' }}>
              Protocol Authentication & Domain Alignment Matrix
            </h3>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              RFC 7208 (SPF), RFC 6376 (DKIM), and RFC 7489 (DMARC) validation status
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Cryptographic Trust:</span>
          <span className="font-mono" style={{
            fontSize: '0.9rem',
            fontWeight: 700,
            color: authTrustScore < 50 ? 'var(--accent-red)' : 'var(--accent-green)'
          }}>
            {authTrustScore} / 100
          </span>
        </div>
      </div>

      {/* 4 Protocol Cards */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
        gap: '14px',
        marginBottom: '16px'
      }}>
        {/* SPF Card */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.6)',
          border: `1px solid ${spf.status === 'pass' ? 'rgba(0, 230, 118, 0.3)' : spf.status === 'fail' ? 'rgba(255, 51, 102, 0.3)' : 'var(--border-subtle)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-main)' }}>SPF (Sender Policy)</span>
            {getStatusBadge(spf.status)}
          </div>
          <p style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', margin: '0 0 8px 0', minHeight: '38px', lineHeight: 1.35 }}>
            {spf.detail}
          </p>
          <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
            <div>Client IP: <span className="font-mono" style={{ color: '#00f0ff' }}>{spf.senderIp || 'Not recorded'}</span></div>
            <div>Domain Alignment: <span style={{ color: spf.aligned ? 'var(--accent-green)' : 'var(--accent-red)' }}>{spf.aligned ? 'Aligned' : 'Misaligned'}</span></div>
          </div>
        </div>

        {/* DKIM Card */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.6)',
          border: `1px solid ${dkim.status === 'pass' ? 'rgba(0, 230, 118, 0.3)' : dkim.status === 'fail' ? 'rgba(255, 51, 102, 0.3)' : 'var(--border-subtle)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-main)' }}>DKIM (Digital Sig)</span>
            {getStatusBadge(dkim.status)}
          </div>
          <p style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', margin: '0 0 8px 0', minHeight: '38px', lineHeight: 1.35 }}>
            {dkim.detail}
          </p>
          <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
            <div>Signing Domain: <span className="font-mono" style={{ color: '#00f0ff' }}>{dkim.signingDomain || 'None'}</span></div>
            <div>Signature Aligned: <span style={{ color: dkim.aligned ? 'var(--accent-green)' : 'var(--accent-red)' }}>{dkim.aligned ? 'Aligned' : 'Misaligned'}</span></div>
          </div>
        </div>

        {/* DMARC Card */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.6)',
          border: `1px solid ${dmarc.status === 'pass' ? 'rgba(0, 230, 118, 0.3)' : dmarc.status === 'fail' ? 'rgba(255, 51, 102, 0.3)' : 'var(--border-subtle)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-main)' }}>DMARC Policy</span>
            {getStatusBadge(dmarc.status)}
          </div>
          <p style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', margin: '0 0 8px 0', minHeight: '38px', lineHeight: 1.35 }}>
            {dmarc.detail}
          </p>
          <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
            <div>Enforcement Policy: <span className="font-mono" style={{ color: 'var(--accent-amber)' }}>p={dmarc.policy}</span></div>
            <div>Verdict: <span style={{ color: dmarc.status === 'pass' ? 'var(--accent-green)' : 'var(--accent-red)' }}>{dmarc.status === 'pass' ? 'Authenticated' : 'Unauthenticated'}</span></div>
          </div>
        </div>

        {/* Domain Alignment Card */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.6)',
          border: `1px solid ${domainAlignment.isFullyAligned ? 'rgba(0, 230, 118, 0.3)' : 'rgba(255, 51, 102, 0.3)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-main)' }}>Domain Alignment</span>
            {domainAlignment.isFullyAligned ? (
              <span className="badge badge-green"><CheckCircle2 size={12} /> FULL MATCH</span>
            ) : (
              <span className="badge badge-red"><Split size={12} /> DIVERGENT</span>
            )}
          </div>
          <p style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', margin: '0 0 8px 0', minHeight: '38px', lineHeight: 1.35 }}>
            {domainAlignment.isFullyAligned
              ? 'RFC 5322 From strictly aligns with SPF Return-Path and DKIM signature domain.'
              : 'Domain mismatch detected across envelope and content headers.'}
          </p>
          <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
            <div>From: <span className="font-mono" style={{ color: '#fff' }}>{domainAlignment.fromDomain || 'None'}</span></div>
            <div>Return-Path: <span className="font-mono" style={{ color: 'var(--accent-amber)' }}>{domainAlignment.returnPathDomain || 'None'}</span></div>
          </div>
        </div>
      </div>

      {/* Header Misalignment Alert Box */}
      {anomalies.some(a => a.type === 'REPLY_TO_MISMATCH' || a.type === 'DISPLAY_NAME_SPOOF') && (
        <div style={{
          background: 'rgba(255, 51, 102, 0.08)',
          border: '1px solid rgba(255, 51, 102, 0.3)',
          borderRadius: 'var(--radius-md)',
          padding: '12px 16px',
          display: 'flex',
          alignItems: 'flex-start',
          gap: '12px'
        }}>
          <XCircle size={20} color="var(--accent-red)" style={{ marginTop: '2px', flexShrink: 0 }} />
          <div>
            <h4 style={{ fontSize: '0.85rem', fontWeight: 700, color: 'var(--accent-red)', margin: '0 0 4px 0' }}>
              Deceptive Addressing & Reply Redirection Detected
            </h4>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: 1.4 }}>
              <div>• <strong>From Address:</strong> <span className="font-mono" style={{ color: '#fff' }}>{maskEmail(from.address)}</span> ({from.name})</div>
              {replyTo.address && replyTo.address !== from.address && (
                <div>
                  • <strong>Redirected Reply-To:</strong> <span className="font-mono" style={{ color: 'var(--accent-red)', fontWeight: 700 }}>{maskEmail(replyTo.address)}</span>
                  <span style={{ color: 'var(--accent-red)', marginLeft: '6px' }}>(Victim replies will be exfiltrated to attacker's external mailbox!)</span>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
