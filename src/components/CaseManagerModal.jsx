import React, { useState, useEffect } from 'react';
import { X, FolderKanban, Plus, Search, ShieldAlert, Link, Calendar, CheckCircle, ExternalLink, Trash2 } from 'lucide-react';

const INITIAL_CASES = [
  {
    id: 'CASE-2026-01',
    name: 'Executive Payroll & Acquisition BEC Ring',
    campaign: 'Operation SilverTerrier (BEC Cluster)',
    status: 'UNDER_INVESTIGATION',
    createdDate: '2026-09-02',
    leadAnalyst: 'Security Analyst J. Vance',
    emailsCount: 4,
    sharedIoc: '102.89.44.12 (Spectranet Nigeria)',
    notes: 'Threat actor impersonating C-suite executives requesting confidential title escrow wires via Chase Bank.'
  },
  {
    id: 'CASE-2026-02',
    name: 'M365 Cloud PhishKit Campaign Q3',
    campaign: 'Operation ColdRiver / APT29 Infrastructure',
    status: 'ESCALATED_CIRT',
    createdDate: '2026-08-28',
    leadAnalyst: 'Threat Hunter M. Chen',
    emailsCount: 9,
    sharedIoc: '185.220.101.4 (Hostkey Russia)',
    notes: 'Homoglyph login-micros0ft domains delivering OAuth credential harvest lures to enterprise employees.'
  },
  {
    id: 'CASE-2026-03',
    name: 'Logistics Invoice SocGholish Dropper',
    campaign: 'TA505 Malware Distribution',
    status: 'CLOSED_NEUTRALIZED',
    createdDate: '2026-08-15',
    leadAnalyst: 'Forensic Investigator S. Lee',
    emailsCount: 2,
    sharedIoc: '45.142.12.8 (Tor Exit Relay)',
    notes: 'Double-extension PDF.EXE invoices containing Cobalt Strike beacon loaders blocked at perimeter.'
  }
];

export function CaseManagerModal({ isOpen, onClose, currentAnalysis }) {
  const [cases, setCases] = useState(() => {
    const saved = localStorage.getItem('aegismail_cases');
    return saved ? JSON.parse(saved) : INITIAL_CASES;
  });

  const [searchQuery, setSearchQuery] = useState('');
  const [isCreating, setIsCreating] = useState(false);
  const [newCaseName, setNewCaseName] = useState('');
  const [newCaseNotes, setNewCaseNotes] = useState('');

  useEffect(() => {
    localStorage.setItem('aegismail_cases', JSON.stringify(cases));
  }, [cases]);

  if (!isOpen) return null;

  const handleCreateCase = (e) => {
    e.preventDefault();
    if (!newCaseName.trim()) return;

    const newCase = {
      id: `CASE-2026-${String(cases.length + 1).padStart(2, '0')}`,
      name: newCaseName.trim(),
      campaign: currentAnalysis?.attribution?.campaignName || 'Unattributed Threat Cluster',
      status: 'UNDER_INVESTIGATION',
      createdDate: new Date().toISOString().split('T')[0],
      leadAnalyst: 'Active SOC Analyst',
      emailsCount: 1,
      sharedIoc: currentAnalysis?.originData?.ip || 'Pending IP extraction',
      notes: newCaseNotes.trim() || 'Initiated from AegisMail Forensics workspace.'
    };

    setCases([newCase, ...cases]);
    setNewCaseName('');
    setNewCaseNotes('');
    setIsCreating(false);
  };

  const handleAddCurrentToCase = (caseId) => {
    setCases(cases.map(c => {
      if (c.id === caseId) {
        return {
          ...c,
          emailsCount: c.emailsCount + 1,
          notes: `${c.notes}\n[Added incident ${currentAnalysis?.evidence?.evidenceId} - Score: ${currentAnalysis?.overallRiskScore}]`
        };
      }
      return c;
    }));
  };

  const handleDeleteCase = (caseId) => {
    setCases(cases.filter(c => c.id !== caseId));
  };

  const filteredCases = cases.filter(c =>
    c.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
    c.campaign.toLowerCase().includes(searchQuery.toLowerCase()) ||
    c.sharedIoc.toLowerCase().includes(searchQuery.toLowerCase()) ||
    c.id.toLowerCase().includes(searchQuery.toLowerCase())
  );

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
        maxWidth: '860px',
        maxHeight: '90vh',
        overflowY: 'auto',
        background: '#0b111e',
        border: '1px solid rgba(179, 136, 255, 0.3)',
        padding: '24px',
        position: 'relative'
      }}>
        {/* Header */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          borderBottom: '1px solid var(--border-subtle)',
          paddingBottom: '14px',
          marginBottom: '18px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <FolderKanban size={22} color="#b388ff" />
            <div>
              <h2 style={{ fontSize: '1.15rem', fontWeight: 800, margin: 0, color: '#fff' }}>
                Incident Case Management & Campaign Clusters
              </h2>
              <span style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                Track related spearphishing incidents, group recurring campaigns, and correlate shared threat infrastructure
              </span>
            </div>
          </div>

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

        {/* Toolbar: Search & New Case Button */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '12px',
          marginBottom: '16px',
          flexWrap: 'wrap'
        }}>
          <div style={{
            position: 'relative',
            flex: 1,
            minWidth: '240px'
          }}>
            <Search size={15} style={{ position: 'absolute', left: '10px', top: '10px', color: 'var(--text-muted)' }} />
            <input
              type="text"
              placeholder="Search case title, campaign name, IOC (IP/domain), or Case ID..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              style={{
                width: '100%',
                padding: '8px 12px 8px 32px',
                background: 'rgba(15, 23, 42, 0.7)',
                border: '1px solid var(--border-subtle)',
                borderRadius: 'var(--radius-md)',
                color: '#fff',
                fontSize: '0.8rem',
                outline: 'none'
              }}
            />
          </div>

          <button
            onClick={() => setIsCreating(!isCreating)}
            className="cyber-btn cyber-btn-primary"
            style={{ fontSize: '0.78rem', padding: '8px 14px' }}
          >
            <Plus size={14} />
            <span>{isCreating ? 'Cancel' : 'New Case Folder'}</span>
          </button>
        </div>

        {/* Create Form */}
        {isCreating && (
          <form onSubmit={handleCreateCase} style={{
            background: 'rgba(15, 23, 42, 0.8)',
            border: '1px solid rgba(0, 240, 255, 0.3)',
            borderRadius: 'var(--radius-md)',
            padding: '16px',
            marginBottom: '18px'
          }}>
            <h4 style={{ fontSize: '0.88rem', color: '#00f0ff', margin: '0 0 10px 0' }}>
              Create New Threat Campaign Case
            </h4>
            <div style={{ marginBottom: '10px' }}>
              <label style={{ fontSize: '0.74rem', color: 'var(--text-muted)', display: 'block', marginBottom: '4px' }}>
                Case Name / Title
              </label>
              <input
                type="text"
                required
                placeholder="e.g., Q3 Vendor Wire Redirection Campaign"
                value={newCaseName}
                onChange={(e) => setNewCaseName(e.target.value)}
                style={{
                  width: '100%',
                  padding: '8px 10px',
                  background: '#070b13',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: '4px',
                  color: '#fff',
                  fontSize: '0.8rem',
                  outline: 'none'
                }}
              />
            </div>
            <div style={{ marginBottom: '12px' }}>
              <label style={{ fontSize: '0.74rem', color: 'var(--text-muted)', display: 'block', marginBottom: '4px' }}>
                Case Notes & Hypotheses
              </label>
              <textarea
                placeholder="Initial observations, targeted business units, attacker infrastructure..."
                value={newCaseNotes}
                onChange={(e) => setNewCaseNotes(e.target.value)}
                style={{
                  width: '100%',
                  padding: '8px 10px',
                  background: '#070b13',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: '4px',
                  color: '#fff',
                  fontSize: '0.78rem',
                  minHeight: '60px',
                  outline: 'none',
                  resize: 'vertical'
                }}
              />
            </div>
            <button type="submit" className="cyber-btn cyber-btn-primary" style={{ fontSize: '0.78rem' }}>
              Save & Open Case
            </button>
          </form>
        )}

        {/* Case List */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          {filteredCases.map(c => {
            const isEscalated = c.status === 'ESCALATED_CIRT';
            const isClosed = c.status === 'CLOSED_NEUTRALIZED';

            return (
              <div
                key={c.id}
                style={{
                  background: 'rgba(15, 23, 42, 0.65)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-md)',
                  padding: '14px 16px',
                  transition: 'all 0.2s'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '6px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span className="font-mono" style={{ fontSize: '0.75rem', color: '#00f0ff', fontWeight: 700 }}>
                      {c.id}
                    </span>
                    <h3 style={{ fontSize: '0.92rem', fontWeight: 700, color: '#fff', margin: 0 }}>
                      {c.name}
                    </h3>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span className={`badge ${isEscalated ? 'badge-red' : isClosed ? 'badge-green' : 'badge-amber'}`} style={{ fontSize: '0.65rem' }}>
                      {c.status.replace(/_/g, ' ')}
                    </span>
                    <button
                      onClick={() => handleDeleteCase(c.id)}
                      style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}
                      title="Delete case"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>

                <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)', marginBottom: '8px' }}>
                  {c.notes}
                </div>

                <div style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  fontSize: '0.72rem',
                  color: 'var(--text-muted)',
                  borderTop: '1px solid rgba(255,255,255,0.06)',
                  paddingTop: '8px',
                  flexWrap: 'wrap',
                  gap: '8px'
                }}>
                  <div>
                    <strong>Attributed Actor:</strong> <span style={{ color: 'var(--accent-purple)' }}>{c.campaign}</span>
                  </div>

                  <div>
                    <strong>Shared Core IOC:</strong> <span className="font-mono" style={{ color: '#00f0ff' }}>{c.sharedIoc}</span>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                    <span>{c.emailsCount} linked emails</span>
                    {currentAnalysis && (
                      <button
                        onClick={() => handleAddCurrentToCase(c.id)}
                        className="cyber-btn cyber-btn-outline"
                        style={{ fontSize: '0.68rem', padding: '3px 8px' }}
                      >
                        + Add Current Email
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
