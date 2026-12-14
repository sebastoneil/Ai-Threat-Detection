import React from 'react';
import { X, Printer, Download, ShieldCheck, FileText, CheckCircle, Hash, Globe, Server } from 'lucide-react';

export function ForensicDocketModal({ isOpen, onClose, analysis, piiMasking }) {
  if (!isOpen || !analysis) return null;

  const {
    evidence,
    parsedEmail,
    overallRiskScore,
    severity,
    primaryClassification,
    originData,
    domainAnalysis,
    authAnalysis,
    trajectoryData,
    nlpAnalysis,
    attribution,
    analyzedAt
  } = analysis;

  // Masking helper
  const mask = (str) => {
    if (!piiMasking || !str || !str.includes('@')) return str;
    const [user, domain] = str.split('@');
    return `${user.slice(0, 2)}***@${domain}`;
  };

  // Export IOCs as STIX 2.1 JSON
  const handleExportStix = () => {
    const stixBundle = {
      type: 'bundle',
      id: `bundle--${evidence.evidenceId}`,
      spec_version: '2.1',
      objects: [
        {
          type: 'report',
          id: `report--${evidence.evidenceId}`,
          name: `Email Threat Forensic Report: ${primaryClassification}`,
          description: attribution.attributionRationale,
          published: new Date().toISOString(),
          confidence: attribution.attributionConfidence === 'HIGH' ? 85 : 60,
          threat_score: overallRiskScore
        },
        {
          type: 'ipv4-addr',
          id: `ipv4-addr--${originData.ip}`,
          value: originData.ip,
          x_isp: originData.geo?.isp,
          x_asn: originData.geo?.asn,
          x_country: originData.geo?.country
        },
        {
          type: 'domain-name',
          id: `domain-name--${domainAnalysis.domain}`,
          value: domainAnalysis.domain,
          x_age_days: domainAnalysis.domainAgeDays,
          x_is_typosquat: domainAnalysis.isTyposquat
        }
      ]
    };

    const blob = new Blob([JSON.stringify(stixBundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `STIX2.1_IOC_${evidence.evidenceId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Export CSV IOCs
  const handleExportCsv = () => {
    let csv = 'Indicator_Type,Indicator_Value,Context,Severity\n';
    csv += `IP_ORIGIN,"${originData.ip}","${originData.geo?.country} - ${originData.geo?.isp}","${severity}"\n`;
    csv += `SENDER_DOMAIN,"${domainAnalysis.domain}","Registrar: ${domainAnalysis.registrar}","${domainAnalysis.riskScore > 50 ? 'HIGH' : 'LOW'}"\n`;
    if (parsedEmail.replyTo?.address && parsedEmail.replyTo.address !== parsedEmail.from.address) {
      csv += `REPLY_TO_SINK,"${parsedEmail.replyTo.address}","Exfiltration Sink","CRITICAL"\n`;
    }
    nlpAnalysis.urlAnalysis?.inspectedLinks?.forEach(l => {
      csv += `URL_PAYLOAD,"${l.url}","Link Analysis","${l.riskScore > 50 ? 'HIGH' : 'MEDIUM'}"\n`;
    });
    nlpAnalysis.attachmentAnalysis?.attachments?.forEach(a => {
      csv += `ATTACHMENT,"${a.filename}","${a.riskNote}","${a.riskLevel}"\n`;
    });

    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `IOC_List_${evidence.evidenceId}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div style={{
      position: 'fixed',
      top: 0,
      left: 0,
      width: '100vw',
      height: '100vh',
      background: 'rgba(5, 8, 15, 0.85)',
      backdropFilter: 'blur(10px)',
      zIndex: 2000,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '20px'
    }}>
      <div className="glass-panel" style={{
        width: '100%',
        maxWidth: '900px',
        maxHeight: '92vh',
        overflowY: 'auto',
        background: '#0b111e',
        border: '1px solid rgba(0, 240, 255, 0.3)',
        boxShadow: '0 20px 60px rgba(0, 0, 0, 0.8)',
        padding: '28px',
        position: 'relative'
      }}>
        {/* Modal Controls */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          borderBottom: '1px solid var(--border-subtle)',
          paddingBottom: '16px',
          marginBottom: '20px'
        }} className="no-print">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <FileText size={20} color="#00f0ff" />
            <h2 style={{ fontSize: '1.2rem', fontWeight: 800, margin: 0, color: '#fff' }}>
              Forensic Intelligence Docket & Law Enforcement Incident Dossier
            </h2>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <button
              onClick={() => window.print()}
              className="cyber-btn cyber-btn-secondary"
              style={{ fontSize: '0.78rem', padding: '6px 12px' }}
            >
              <Printer size={14} />
              <span>Print / PDF</span>
            </button>

            <button
              onClick={handleExportStix}
              className="cyber-btn cyber-btn-outline"
              style={{ fontSize: '0.78rem', padding: '6px 12px' }}
            >
              <Download size={14} />
              <span>STIX 2.1</span>
            </button>

            <button
              onClick={handleExportCsv}
              className="cyber-btn cyber-btn-secondary"
              style={{ fontSize: '0.78rem', padding: '6px 12px' }}
            >
              <Download size={14} />
              <span>CSV IOCs</span>
            </button>

            <button
              onClick={onClose}
              style={{
                background: 'transparent',
                border: 'none',
                color: 'var(--text-muted)',
                cursor: 'pointer',
                padding: '4px'
              }}
            >
              <X size={20} />
            </button>
          </div>
        </div>

        {/* PRINTABLE DOCKET BODY */}
        <div id="forensic-docket-printable" style={{ color: '#cbd5e1', fontSize: '0.82rem', lineHeight: 1.5 }}>
          {/* Header Block */}
          <div style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
            borderBottom: '2px solid rgba(255, 255, 255, 0.1)',
            paddingBottom: '16px',
            marginBottom: '20px'
          }}>
            <div>
              <div style={{ fontSize: '1.25rem', fontWeight: 800, color: '#ffffff', letterSpacing: '-0.02em' }}>
                AEGISMAIL FORENSIC INTELLIGENCE DOCKET
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                OFFICIAL CYBERCRIME & THREAT ATTRIBUTION EVIDENTIARY RECORD
              </div>
              <div style={{ fontSize: '0.75rem', color: '#00f0ff', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                DOCKET ID: {evidence.evidenceId} • INCIDENT REF: #{evidence.evidenceId.slice(-6)}
              </div>
            </div>

            <div style={{ textAlign: 'right' }}>
              <span className={`badge ${severity === 'CRITICAL' || severity === 'HIGH' ? 'badge-red' : 'badge-green'}`} style={{ fontSize: '0.8rem', padding: '4px 12px' }}>
                {severity} SEVERITY
              </span>
              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                EXAMINED AT: {analyzedAt.replace('T', ' ').substring(0, 19)} UTC
              </div>
            </div>
          </div>

          {/* Cryptographic Evidence Fingerprint Seal */}
          <div style={{
            background: 'rgba(0, 240, 255, 0.05)',
            border: '1px solid rgba(0, 240, 255, 0.25)',
            borderRadius: 'var(--radius-md)',
            padding: '14px 18px',
            marginBottom: '20px'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
              <Hash size={16} color="#00f0ff" />
              <span style={{ fontSize: '0.8rem', fontWeight: 700, color: '#00f0ff', textTransform: 'uppercase' }}>
                Cryptographic Evidence Integrity Seal (Chain-of-Custody)
              </span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '4px', fontFamily: 'var(--font-mono)', fontSize: '0.73rem' }}>
              <div>
                <span style={{ color: 'var(--text-muted)' }}>SHA-256: </span>
                <span style={{ color: '#ffffff', wordBreak: 'break-all' }}>{evidence.sha256}</span>
              </div>
              <div>
                <span style={{ color: 'var(--text-muted)' }}>SHA-1: </span>
                <span style={{ color: '#cbd5e1', wordBreak: 'break-all' }}>{evidence.sha1}</span>
              </div>
              <div>
                <span style={{ color: 'var(--text-muted)' }}>MD5: </span>
                <span style={{ color: '#cbd5e1' }}>{evidence.md5}</span>
              </div>
              <div style={{ color: 'var(--text-muted)', marginTop: '4px', fontSize: '0.7rem' }}>
                Payload Size: {evidence.payloadSizeBytes} bytes • Ingestion Custodian: {evidence.chainOfCustody.custodian}
              </div>
            </div>
          </div>

          {/* Executive Verdict & Attribution Summary */}
          <div style={{ marginBottom: '20px' }}>
            <h3 style={{ fontSize: '0.92rem', fontWeight: 700, color: '#fff', marginBottom: '8px', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              1. Executive Threat Classification & Attribution Findings
            </h3>
            <div style={{
              background: 'rgba(15, 23, 42, 0.6)',
              border: '1px solid var(--border-subtle)',
              borderRadius: 'var(--radius-md)',
              padding: '14px',
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
              gap: '12px'
            }}>
              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.7rem' }}>PRIMARY VERDICT</span>
                <strong style={{ color: severity === 'CRITICAL' ? 'var(--accent-red)' : '#fff', fontSize: '0.9rem' }}>
                  {primaryClassification}
                </strong>
              </div>

              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.7rem' }}>CAMPAIGN / ACTOR PROFILE</span>
                <strong style={{ color: 'var(--accent-cyan)', fontSize: '0.9rem' }}>
                  {attribution.campaignName}
                </strong>
              </div>

              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.7rem' }}>EARLIEST RELIABLE ORIGIN</span>
                <span className="font-mono" style={{ color: '#fff', fontSize: '0.85rem' }}>
                  {originData.ip} ({originData.geo?.city}, {originData.geo?.country})
                </span>
              </div>

              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.7rem' }}>COMPOSITE RISK INDEX</span>
                <span className="font-mono" style={{ color: overallRiskScore > 50 ? 'var(--accent-red)' : 'var(--accent-green)', fontWeight: 700, fontSize: '0.95rem' }}>
                  {overallRiskScore} / 100
                </span>
              </div>
            </div>

            <p style={{ marginTop: '10px', fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
              <strong>Investigative Assessment:</strong> {attribution.attributionRationale}
            </p>
          </div>

          {/* Protocol Conformance & Authentication */}
          <div style={{ marginBottom: '20px' }}>
            <h3 style={{ fontSize: '0.92rem', fontWeight: 700, color: '#fff', marginBottom: '8px', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              2. Protocol Conformance & Domain Alignment
            </h3>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.76rem' }}>
              <tbody>
                <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
                  <td style={{ padding: '6px 0', color: 'var(--text-muted)', width: '200px' }}>Header From:</td>
                  <td className="font-mono" style={{ padding: '6px 0', color: '#fff' }}>{mask(parsedEmail.from.address)} ({parsedEmail.from.name})</td>
                </tr>
                <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
                  <td style={{ padding: '6px 0', color: 'var(--text-muted)' }}>Envelope Return-Path:</td>
                  <td className="font-mono" style={{ padding: '6px 0', color: '#cbd5e1' }}>{mask(parsedEmail.returnPath.address)}</td>
                </tr>
                <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
                  <td style={{ padding: '6px 0', color: 'var(--text-muted)' }}>Designated Reply-To:</td>
                  <td className="font-mono" style={{ padding: '6px 0', color: parsedEmail.replyTo?.address && parsedEmail.replyTo.address !== parsedEmail.from.address ? 'var(--accent-red)' : '#cbd5e1' }}>
                    {mask(parsedEmail.replyTo.address || 'Same as From')}
                  </td>
                </tr>
                <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
                  <td style={{ padding: '6px 0', color: 'var(--text-muted)' }}>SPF (RFC 7208):</td>
                  <td style={{ padding: '6px 0' }}>
                    <span style={{ fontWeight: 700, color: authAnalysis.spf.status === 'pass' ? 'var(--accent-green)' : 'var(--accent-red)' }}>
                      {authAnalysis.spf.status.toUpperCase()}
                    </span> — {authAnalysis.spf.detail}
                  </td>
                </tr>
                <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
                  <td style={{ padding: '6px 0', color: 'var(--text-muted)' }}>DKIM (RFC 6376):</td>
                  <td style={{ padding: '6px 0' }}>
                    <span style={{ fontWeight: 700, color: authAnalysis.dkim.status === 'pass' ? 'var(--accent-green)' : 'var(--accent-amber)' }}>
                      {authAnalysis.dkim.status.toUpperCase()}
                    </span> — {authAnalysis.dkim.detail}
                  </td>
                </tr>
                <tr>
                  <td style={{ padding: '6px 0', color: 'var(--text-muted)' }}>DMARC (RFC 7489):</td>
                  <td style={{ padding: '6px 0' }}>
                    <span style={{ fontWeight: 700, color: authAnalysis.dmarc.status === 'pass' ? 'var(--accent-green)' : 'var(--accent-red)' }}>
                      {authAnalysis.dmarc.status.toUpperCase()}
                    </span> (Policy: {authAnalysis.dmarc.policy}) — {authAnalysis.dmarc.detail}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Hop Path Audit Trail */}
          <div style={{ marginBottom: '20px' }}>
            <h3 style={{ fontSize: '0.92rem', fontWeight: 700, color: '#fff', marginBottom: '8px', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              3. SMTP Transmission Relay Chain (Hop-by-Hop)
            </h3>
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.74rem' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--border-subtle)', color: 'var(--text-muted)', textAlign: 'left' }}>
                    <th style={{ padding: '6px 8px' }}>Hop</th>
                    <th style={{ padding: '6px 8px' }}>From IP</th>
                    <th style={{ padding: '6px 8px' }}>Relay Host</th>
                    <th style={{ padding: '6px 8px' }}>Geo Location</th>
                    <th style={{ padding: '6px 8px' }}>ISP / ASN</th>
                    <th style={{ padding: '6px 8px' }}>Transit Delay</th>
                  </tr>
                </thead>
                <tbody>
                  {trajectoryData.trajectory.map((hop) => (
                    <tr key={hop.hopNumber} style={{ borderBottom: '1px solid rgba(255,255,255,0.04)' }}>
                      <td style={{ padding: '6px 8px' }}>#{hop.hopNumber}</td>
                      <td className="font-mono" style={{ padding: '6px 8px', color: '#00f0ff' }}>{hop.ip}</td>
                      <td style={{ padding: '6px 8px', color: '#cbd5e1' }}>{hop.fromHost}</td>
                      <td style={{ padding: '6px 8px' }}>{hop.geo?.city}, {hop.geo?.country}</td>
                      <td style={{ padding: '6px 8px', color: 'var(--text-secondary)' }}>{hop.geo?.isp}</td>
                      <td className="font-mono" style={{ padding: '6px 8px' }}>+{hop.delaySeconds}s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Extracted Indicators of Compromise (IOCs) */}
          <div style={{ marginBottom: '24px' }}>
            <h3 style={{ fontSize: '0.92rem', fontWeight: 700, color: '#fff', marginBottom: '8px', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              4. Forensic Indicators of Compromise (IOC Docket)
            </h3>
            <div style={{
              background: 'rgba(0,0,0,0.4)',
              border: '1px solid var(--border-subtle)',
              borderRadius: 'var(--radius-md)',
              padding: '12px',
              fontSize: '0.74rem',
              fontFamily: 'var(--font-mono)'
            }}>
              <div>• <strong>IP (Origin):</strong> {originData.ip} [{originData.geo?.country} - {originData.geo?.isp}]</div>
              <div>• <strong>Domain (Sender):</strong> {domainAnalysis.domain} [Age: {domainAnalysis.domainAgeDays}d]</div>
              {parsedEmail.replyTo?.address && parsedEmail.replyTo.address !== parsedEmail.from.address && (
                <div>• <strong>Email (Reply Exfiltration):</strong> {parsedEmail.replyTo.address}</div>
              )}
              {nlpAnalysis.urlAnalysis?.inspectedLinks?.map((l, i) => (
                <div key={i}>• <strong>URL (Payload):</strong> {l.url}</div>
              ))}
              {nlpAnalysis.attachmentAnalysis?.attachments?.map((a, i) => (
                <div key={i}>• <strong>File (Attachment):</strong> {a.filename} [{a.riskNote}]</div>
              ))}
            </div>
          </div>

          {/* Legal Sign-Off Block */}
          <div style={{
            borderTop: '1px solid var(--border-subtle)',
            paddingTop: '16px',
            display: 'grid',
            gridTemplateColumns: 'repeat(2, 1fr)',
            gap: '20px',
            fontSize: '0.74rem',
            color: 'var(--text-muted)'
          }}>
            <div>
              <div>FORENSIC EXAMINER SIGNATURE:</div>
              <div style={{ height: '32px', borderBottom: '1px solid #64748b', marginTop: '12px' }}></div>
              <div style={{ marginTop: '4px' }}>AegisMail Automated Forensics Core v4.2</div>
            </div>

            <div>
              <div>INCIDENT RESPONSE LEAD REVIEW:</div>
              <div style={{ height: '32px', borderBottom: '1px solid #64748b', marginTop: '12px' }}></div>
              <div style={{ marginTop: '4px' }}>Status: Approved for Law Enforcement / Remediation</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
