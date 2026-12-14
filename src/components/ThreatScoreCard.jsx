import React from 'react';
import { AlertTriangle, ShieldCheck, ShieldAlert, Globe, Server, UserX, Link2, ExternalLink } from 'lucide-react';

export function ThreatScoreCard({ analysis, piiMasking }) {
  if (!analysis) return null;

  const {
    overallRiskScore,
    severity,
    primaryClassification,
    parsedEmail,
    originData,
    domainAnalysis,
    authAnalysis,
    nlpAnalysis,
    attribution
  } = analysis;

  // Masking helper
  const mask = (str, type = 'email') => {
    if (!piiMasking || !str) return str;
    if (type === 'email' && str.includes('@')) {
      const [user, domain] = str.split('@');
      return `${user.slice(0, 2)}***@${domain}`;
    }
    if (type === 'name') {
      return str.split(' ').map(part => part.slice(0, 1) + '***').join(' ');
    }
    return str;
  };

  // Color selection based on risk
  let scoreColor = 'var(--accent-green)';
  let glowColor = 'var(--accent-green-glow)';
  let bgGradient = 'linear-gradient(135deg, rgba(0, 230, 118, 0.15) 0%, rgba(0, 230, 118, 0.02) 100%)';
  let IconComponent = ShieldCheck;

  if (overallRiskScore >= 75) {
    scoreColor = 'var(--accent-red)';
    glowColor = 'var(--accent-red-glow)';
    bgGradient = 'linear-gradient(135deg, rgba(255, 51, 102, 0.2) 0%, rgba(255, 51, 102, 0.03) 100%)';
    IconComponent = ShieldAlert;
  } else if (overallRiskScore >= 55) {
    scoreColor = 'var(--accent-red)';
    glowColor = 'var(--accent-red-glow)';
    bgGradient = 'linear-gradient(135deg, rgba(255, 51, 102, 0.15) 0%, rgba(255, 51, 102, 0.02) 100%)';
    IconComponent = ShieldAlert;
  } else if (overallRiskScore >= 30) {
    scoreColor = 'var(--accent-amber)';
    glowColor = 'var(--accent-amber-glow)';
    bgGradient = 'linear-gradient(135deg, rgba(255, 170, 0, 0.15) 0%, rgba(255, 170, 0, 0.02) 100%)';
    IconComponent = AlertTriangle;
  }

  // Calculate circular meter stroke offset (circumference = 2 * PI * 42 ~= 264)
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (overallRiskScore / 100) * circumference;

  return (
    <div className="glass-panel" style={{
      padding: '24px',
      background: bgGradient,
      border: `1px solid ${scoreColor}44`,
      position: 'relative',
      overflow: 'hidden'
    }}>
      {/* Top Banner Row */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '20px',
        marginBottom: '20px'
      }}>
        {/* Score & Gauge Section */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '20px' }}>
          {/* Circular SVG Gauge */}
          <div style={{ position: 'relative', width: '108px', height: '108px' }}>
            <svg width="108" height="108" style={{ transform: 'rotate(-90deg)' }}>
              {/* Background circle */}
              <circle
                cx="54"
                cy="54"
                r={radius}
                fill="transparent"
                stroke="rgba(255, 255, 255, 0.1)"
                strokeWidth="8"
              />
              {/* Animated Progress Circle */}
              <circle
                cx="54"
                cy="54"
                r={radius}
                fill="transparent"
                stroke={scoreColor}
                strokeWidth="8"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                strokeLinecap="round"
                style={{
                  transition: 'stroke-dashoffset 1s ease-in-out',
                  filter: `drop-shadow(0 0 8px ${scoreColor})`
                }}
              />
            </svg>
            <div style={{
              position: 'absolute',
              top: 0,
              left: 0,
              width: '100%',
              height: '100%',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center'
            }}>
              <span className="font-mono" style={{ fontSize: '1.8rem', fontWeight: 800, color: scoreColor, lineHeight: 1 }}>
                {overallRiskScore}
              </span>
              <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                / 100 RISK
              </span>
            </div>
          </div>

          {/* Classification & Verdict Title */}
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
              <span className={`badge ${
                severity === 'CRITICAL' ? 'badge-red' :
                severity === 'HIGH' ? 'badge-red' :
                severity === 'MEDIUM' ? 'badge-amber' : 'badge-green'
              }`}>
                {severity} SEVERITY
              </span>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>•</span>
              <span className="font-mono" style={{ fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>
                ATTRIBUTION: {attribution?.campaignName || 'Standard Traffic'}
              </span>
            </div>

            <h2 style={{
              fontSize: '1.5rem',
              fontWeight: 800,
              color: '#ffffff',
              margin: '0 0 6px 0',
              display: 'flex',
              alignItems: 'center',
              gap: '10px'
            }}>
              <IconComponent size={26} color={scoreColor} />
              {primaryClassification}
            </h2>

            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', maxWidth: '640px', margin: 0, lineHeight: 1.4 }}>
              {severity === 'CLEAN'
                ? 'Email headers, cryptographic signatures, and transmission hops strictly align with authorized corporate infrastructure. No deceptive indicators detected.'
                : attribution?.attributionRationale || 'Multiple critical indicators of compromise detected in header routing, domain registration, and message language.'}
            </p>
          </div>
        </div>

        {/* Quick Triage Indicators */}
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(2, minmax(130px, 1fr))',
          gap: '10px',
          background: 'rgba(0, 0, 0, 0.3)',
          padding: '12px 16px',
          borderRadius: 'var(--radius-md)',
          border: '1px solid var(--border-subtle)'
        }}>
          <div>
            <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', display: 'block' }}>ORIGIN COUNTRY</span>
            <span style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-main)' }}>
              {originData?.geo?.country || 'Unknown'}
            </span>
          </div>

          <div>
            <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', display: 'block' }}>ORIGIN IP</span>
            <span className="font-mono" style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--accent-cyan)' }}>
              {originData?.ip || 'N/A'}
            </span>
          </div>

          <div>
            <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', display: 'block' }}>DMARC STATUS</span>
            <span style={{
              fontSize: '0.82rem',
              fontWeight: 700,
              color: authAnalysis?.dmarc?.status === 'pass' ? 'var(--accent-green)' : 'var(--accent-red)'
            }}>
              {authAnalysis?.dmarc?.status?.toUpperCase() || 'NONE'}
            </span>
          </div>

          <div>
            <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', display: 'block' }}>SENDER DOMAIN</span>
            <span className="font-mono" style={{ fontSize: '0.82rem', color: 'var(--text-main)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', display: 'block', maxWidth: '140px' }}>
              {domainAnalysis?.domain || 'unknown'}
            </span>
          </div>
        </div>
      </div>

      {/* Forensic Factor Progress Bars */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
        gap: '14px',
        paddingTop: '16px',
        borderTop: '1px solid rgba(255, 255, 255, 0.08)'
      }}>
        {/* Protocol & Auth */}
        <div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', marginBottom: '4px' }}>
            <span style={{ color: 'var(--text-secondary)' }}>SPF / DKIM / DMARC Auth</span>
            <span className="font-mono" style={{ color: authAnalysis?.authTrustScore < 50 ? 'var(--accent-red)' : 'var(--accent-green)' }}>
              {authAnalysis?.authTrustScore}/100 Trust
            </span>
          </div>
          <div style={{ width: '100%', height: '6px', background: 'rgba(255, 255, 255, 0.08)', borderRadius: '3px', overflow: 'hidden' }}>
            <div style={{
              width: `${authAnalysis?.authTrustScore || 0}%`,
              height: '100%',
              background: authAnalysis?.authTrustScore < 50 ? 'var(--accent-red)' : 'var(--accent-green)',
              borderRadius: '3px',
              transition: 'width 0.8s ease'
            }} />
          </div>
        </div>

        {/* Domain Squatting */}
        <div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', marginBottom: '4px' }}>
            <span style={{ color: 'var(--text-secondary)' }}>Domain & Typosquatting</span>
            <span className="font-mono" style={{ color: domainAnalysis?.riskScore > 50 ? 'var(--accent-red)' : 'var(--accent-green)' }}>
              {domainAnalysis?.riskScore}/100 Threat
            </span>
          </div>
          <div style={{ width: '100%', height: '6px', background: 'rgba(255, 255, 255, 0.08)', borderRadius: '3px', overflow: 'hidden' }}>
            <div style={{
              width: `${domainAnalysis?.riskScore || 0}%`,
              height: '100%',
              background: domainAnalysis?.riskScore > 50 ? 'var(--accent-red)' : 'var(--accent-green)',
              borderRadius: '3px',
              transition: 'width 0.8s ease'
            }} />
          </div>
        </div>

        {/* Social Engineering */}
        <div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', marginBottom: '4px' }}>
            <span style={{ color: 'var(--text-secondary)' }}>Urgency & Social Engineering</span>
            <span className="font-mono" style={{ color: nlpAnalysis?.compositeNlpScore > 40 ? 'var(--accent-red)' : 'var(--accent-green)' }}>
              {nlpAnalysis?.compositeNlpScore}/100 Urgency
            </span>
          </div>
          <div style={{ width: '100%', height: '6px', background: 'rgba(255, 255, 255, 0.08)', borderRadius: '3px', overflow: 'hidden' }}>
            <div style={{
              width: `${nlpAnalysis?.compositeNlpScore || 0}%`,
              height: '100%',
              background: nlpAnalysis?.compositeNlpScore > 40 ? 'var(--accent-red)' : 'var(--accent-green)',
              borderRadius: '3px',
              transition: 'width 0.8s ease'
            }} />
          </div>
        </div>

        {/* Origin Infrastructure */}
        <div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', marginBottom: '4px' }}>
            <span style={{ color: 'var(--text-secondary)' }}>Infrastructure Category</span>
            <span className="font-mono" style={{
              color: originData?.geo?.connectionType?.includes('BULLETPROOF') || originData?.geo?.connectionType?.includes('TOR')
                ? 'var(--accent-red)' : 'var(--accent-cyan)'
            }}>
              {originData?.geo?.connectionType?.replace(/_/g, ' ') || 'STANDARD'}
            </span>
          </div>
          <div style={{ width: '100%', height: '6px', background: 'rgba(255, 255, 255, 0.08)', borderRadius: '3px', overflow: 'hidden' }}>
            <div style={{
              width: originData?.geo?.connectionType?.includes('BULLETPROOF') || originData?.geo?.connectionType?.includes('TOR') ? '95%' : '20%',
              height: '100%',
              background: originData?.geo?.connectionType?.includes('BULLETPROOF') || originData?.geo?.connectionType?.includes('TOR') ? 'var(--accent-red)' : 'var(--accent-cyan)',
              borderRadius: '3px',
              transition: 'width 0.8s ease'
            }} />
          </div>
        </div>
      </div>

      {/* MITRE ATT&CK Badges Bar */}
      {nlpAnalysis?.mitreTechniques && nlpAnalysis.mitreTechniques.length > 0 && (
        <div style={{
          marginTop: '18px',
          paddingTop: '14px',
          borderTop: '1px solid rgba(255, 255, 255, 0.06)',
          display: 'flex',
          alignItems: 'center',
          gap: '10px',
          flexWrap: 'wrap'
        }}>
          <span style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            MITRE ATT&CK Matrix:
          </span>
          {nlpAnalysis.mitreTechniques.map((tech) => (
            <span
              key={tech.id}
              className="badge badge-purple"
              style={{ cursor: 'pointer', fontSize: '0.72rem' }}
              title={`${tech.name} (${tech.phase}): ${tech.description}`}
            >
              <strong>{tech.id}</strong> {tech.name}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
