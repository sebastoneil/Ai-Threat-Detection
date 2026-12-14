import React from 'react';
import { AlertTriangle, Zap, DollarSign, KeyRound, Link2, Paperclip, ExternalLink, ShieldAlert } from 'lucide-react';

export function NlpThreatBreakdown({ nlpAnalysis, bodyText, piiMasking }) {
  if (!nlpAnalysis) return null;

  const {
    urgencyScore,
    financialScore,
    credentialScore,
    coercionScore,
    detectedUrgencyTerms,
    detectedFinancialTerms,
    detectedCredentialTerms,
    detectedCoercionTerms,
    urlAnalysis,
    attachmentAnalysis
  } = nlpAnalysis;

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
            background: 'rgba(255, 51, 102, 0.12)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <Zap size={18} color="var(--accent-red)" />
          </div>
          <div>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#fff' }}>
              NLP Content Analysis, Social Engineering & Payload Forensics
            </h3>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Behavioral urgency heuristics, BEC financial patterns, and deceptive link/attachment inspection
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '6px' }}>
          {financialScore > 40 && <span className="badge badge-red">BEC WIRE TRIGGER</span>}
          {credentialScore > 40 && <span className="badge badge-red">CREDENTIAL HARVEST</span>}
          {urgencyScore > 40 && <span className="badge badge-amber">HIGH URGENCY</span>}
        </div>
      </div>

      {/* Grid of 3 Threat Categories */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
        gap: '14px',
        marginBottom: '18px'
      }}>
        {/* Urgency & Psychological Coercion */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.6)',
          border: `1px solid ${urgencyScore > 40 ? 'rgba(255, 170, 0, 0.3)' : 'var(--border-subtle)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-main)', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Zap size={14} color="var(--accent-amber)" /> Urgency & Pressure
            </span>
            <span className="font-mono" style={{ fontSize: '0.82rem', fontWeight: 700, color: urgencyScore > 40 ? 'var(--accent-amber)' : 'var(--text-muted)' }}>
              {urgencyScore}%
            </span>
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', marginBottom: '8px' }}>
            Pressure cues manufactured to bypass standard verification protocols:
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
            {detectedUrgencyTerms.length > 0 ? (
              detectedUrgencyTerms.map(term => (
                <span key={term} className="badge badge-amber" style={{ fontSize: '0.68rem', textTransform: 'none' }}>
                  "{term}"
                </span>
              ))
            ) : (
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>No urgent manipulation terms detected</span>
            )}
          </div>
        </div>

        {/* Financial BEC & Wire Fraud */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.6)',
          border: `1px solid ${financialScore > 40 ? 'rgba(255, 51, 102, 0.3)' : 'var(--border-subtle)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-main)', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <DollarSign size={14} color="var(--accent-red)" /> BEC Financial Cues
            </span>
            <span className="font-mono" style={{ fontSize: '0.82rem', fontWeight: 700, color: financialScore > 40 ? 'var(--accent-red)' : 'var(--text-muted)' }}>
              {financialScore}%
            </span>
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', marginBottom: '8px' }}>
            Payment diversion, fraudulent bank updates, and wire transfer triggers:
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
            {detectedFinancialTerms.length > 0 ? (
              detectedFinancialTerms.map(term => (
                <span key={term} className="badge badge-red" style={{ fontSize: '0.68rem', textTransform: 'none' }}>
                  "{term}"
                </span>
              ))
            ) : (
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>No fraudulent payment keywords detected</span>
            )}
          </div>
        </div>

        {/* Credential Harvesting & Auth Theft */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.6)',
          border: `1px solid ${credentialScore > 40 ? 'rgba(255, 51, 102, 0.3)' : 'var(--border-subtle)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-main)', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <KeyRound size={14} color="var(--accent-purple)" /> Credential Harvesting
            </span>
            <span className="font-mono" style={{ fontSize: '0.82rem', fontWeight: 700, color: credentialScore > 40 ? 'var(--accent-purple)' : 'var(--text-muted)' }}>
              {credentialScore}%
            </span>
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', marginBottom: '8px' }}>
            Account expiration, MFA prompts, and identity verification lures:
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
            {detectedCredentialTerms.length > 0 ? (
              detectedCredentialTerms.map(term => (
                <span key={term} className="badge badge-purple" style={{ fontSize: '0.68rem', textTransform: 'none' }}>
                  "{term}"
                </span>
              ))
            ) : (
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>No credential harvesting lures detected</span>
            )}
          </div>
        </div>
      </div>

      {/* Deceptive Hyperlink Forensics */}
      {urlAnalysis && urlAnalysis.inspectedLinks.length > 0 && (
        <div style={{
          background: 'rgba(15, 23, 42, 0.65)',
          border: `1px solid ${urlAnalysis.linkAnomalies.length > 0 ? 'rgba(255, 51, 102, 0.35)' : 'var(--border-subtle)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px',
          marginBottom: '16px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
            <span style={{ fontSize: '0.85rem', fontWeight: 700, color: '#fff', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Link2 size={16} color="#00f0ff" />
              Extracted Hyperlinks ({urlAnalysis.totalLinksFound})
            </span>
            {urlAnalysis.linkAnomalies.length > 0 && (
              <span className="badge badge-red">
                <ShieldAlert size={12} /> CRITICAL LINK DECEPTION DETECTED
              </span>
            )}
          </div>

          {/* Link Deception Anomalies */}
          {urlAnalysis.linkAnomalies.map((anom, idx) => (
            <div key={`link-anom-${idx}`} style={{
              background: 'rgba(255, 51, 102, 0.12)',
              border: '1px solid rgba(255, 51, 102, 0.3)',
              borderRadius: '6px',
              padding: '10px 12px',
              marginBottom: '8px',
              fontSize: '0.78rem'
            }}>
              <div style={{ fontWeight: 700, color: 'var(--accent-red)', marginBottom: '4px' }}>
                {anom.type === 'ANCHOR_TEXT_MISMATCH' ? 'Hyperlink Mismatch (Spoofed Destination)' : 'Raw IP URL'}
              </div>
              <div style={{ color: 'var(--text-secondary)', marginBottom: '4px' }}>
                {anom.description}
              </div>
              {anom.label && (
                <div className="font-mono" style={{ fontSize: '0.72rem' }}>
                  <span style={{ color: 'var(--accent-green)' }}>Visible Text: </span>{anom.label}
                  <br />
                  <span style={{ color: 'var(--accent-red)' }}>Actual Target: </span>{anom.href}
                </div>
              )}
            </div>
          ))}

          {/* Unique URLs List */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {urlAnalysis.inspectedLinks.map((link, idx) => (
              <div key={`url-row-${idx}`} style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '6px 10px',
                background: 'rgba(0,0,0,0.25)',
                borderRadius: '4px',
                fontSize: '0.76rem'
              }}>
                <div className="font-mono" style={{ color: link.riskScore > 50 ? 'var(--accent-red)' : '#00f0ff', maxWidth: '75%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {link.url}
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  {link.flags.length > 0 && (
                    <span style={{ fontSize: '0.7rem', color: 'var(--accent-amber)' }}>
                      {link.flags[0]}
                    </span>
                  )}
                  <span className={`badge ${link.riskScore > 50 ? 'badge-red' : 'badge-green'}`} style={{ fontSize: '0.65rem' }}>
                    {link.riskScore > 50 ? 'MALICIOUS' : 'CLEAN'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Attachment Threat Inspector */}
      {attachmentAnalysis && attachmentAnalysis.attachments.length > 0 && (
        <div style={{
          background: 'rgba(15, 23, 42, 0.65)',
          border: `1px solid ${attachmentAnalysis.hasHighRiskAttachment ? 'rgba(255, 51, 102, 0.4)' : 'var(--border-subtle)'}`,
          borderRadius: 'var(--radius-md)',
          padding: '14px'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
            <span style={{ fontSize: '0.85rem', fontWeight: 700, color: '#fff', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Paperclip size={16} color="var(--accent-red)" />
              Detected Attachments & Payload Analysis ({attachmentAnalysis.attachments.length})
            </span>
            {attachmentAnalysis.hasHighRiskAttachment && (
              <span className="badge badge-red">
                <ShieldAlert size={12} /> WEAPONIZED PAYLOAD DETECTED
              </span>
            )}
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {attachmentAnalysis.attachments.map((att, idx) => (
              <div key={`att-${idx}`} style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '8px 12px',
                background: att.riskLevel === 'CRITICAL' ? 'rgba(255, 51, 102, 0.1)' : 'rgba(0,0,0,0.25)',
                border: att.riskLevel === 'CRITICAL' ? '1px solid rgba(255, 51, 102, 0.3)' : '1px solid var(--border-subtle)',
                borderRadius: '6px'
              }}>
                <div>
                  <div className="font-mono" style={{ fontSize: '0.82rem', fontWeight: 700, color: att.riskLevel === 'CRITICAL' ? 'var(--accent-red)' : '#fff' }}>
                    {att.filename}
                  </div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
                    {att.riskNote}
                  </div>
                </div>

                <span className={`badge ${att.riskLevel === 'CRITICAL' ? 'badge-red' : att.riskLevel === 'HIGH' ? 'badge-red' : 'badge-amber'}`}>
                  {att.riskLevel} THREAT
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
