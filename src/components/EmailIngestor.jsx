import React, { useState, useRef } from 'react';
import { Upload, Play, RefreshCw, Sparkles, FileText, CheckCircle, AlertOctagon } from 'lucide-react';

export function EmailIngestor({
  rawContent,
  setRawContent,
  onAnalyze,
  isAnalyzing,
  scenarios,
  selectedScenarioId,
  onSelectScenario
}) {
  const [isDragOver, setIsDragOver] = useState(false);
  const fileInputRef = useRef(null);

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragOver(true);
  };

  const handleDragLeave = () => {
    setIsDragOver(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      readFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileInput = (e) => {
    if (e.target.files && e.target.files[0]) {
      readFile(e.target.files[0]);
    }
  };

  const readFile = (file) => {
    const reader = new FileReader();
    reader.onload = (event) => {
      const content = event.target.result;
      setRawContent(content);
    };
    reader.readAsText(file);
  };

  return (
    <div className="glass-panel" style={{ padding: '20px', marginBottom: '20px' }}>
      {/* Quick Benchmark Scenarios Bar */}
      <div style={{ marginBottom: '16px' }}>
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '10px',
          marginBottom: '10px'
        }}>
          <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            Pre-Loaded Attack Scenarios & Benchmarks:
          </span>
          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
            Click any scenario to immediately load and trace its forensic path
          </span>
        </div>

        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
          gap: '8px'
        }}>
          {scenarios.map((sc) => {
            const isSelected = selectedScenarioId === sc.id;
            const isCritical = sc.severity === 'CRITICAL';
            const isClean = sc.severity === 'CLEAN';

            return (
              <button
                key={sc.id}
                onClick={() => onSelectScenario(sc.id)}
                style={{
                  background: isSelected
                    ? 'linear-gradient(135deg, rgba(0, 240, 255, 0.2) 0%, rgba(17, 26, 44, 0.9) 100%)'
                    : 'rgba(15, 23, 42, 0.65)',
                  border: isSelected
                    ? '1px solid var(--accent-cyan)'
                    : '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-md)',
                  padding: '10px 12px',
                  textAlign: 'left',
                  cursor: 'pointer',
                  transition: 'all 0.2s',
                  boxShadow: isSelected ? '0 0 12px rgba(0, 240, 255, 0.2)' : 'none',
                  outline: 'none'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                  <span className={`badge ${isCritical ? 'badge-red' : isClean ? 'badge-green' : 'badge-amber'}`} style={{ fontSize: '0.62rem', padding: '1px 6px' }}>
                    {sc.severity}
                  </span>
                  {isSelected && <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: 'var(--accent-cyan)' }} />}
                </div>
                <div style={{
                  fontSize: '0.78rem',
                  fontWeight: 700,
                  color: isSelected ? '#ffffff' : '#e2e8f0',
                  whiteSpace: 'nowrap',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis'
                }}>
                  {sc.title}
                </div>
                <div style={{
                  fontSize: '0.68rem',
                  color: 'var(--text-muted)',
                  marginTop: '2px',
                  whiteSpace: 'nowrap',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis'
                }}>
                  {sc.threatCategory}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Editor & Dropzone */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '12px' }}>
        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          style={{
            position: 'relative',
            border: isDragOver ? '2px dashed var(--accent-cyan)' : '1px solid var(--border-subtle)',
            borderRadius: 'var(--radius-md)',
            background: isDragOver ? 'rgba(0, 240, 255, 0.05)' : '#070b13',
            transition: 'all 0.2s'
          }}
        >
          {/* Action Header on top of Editor */}
          <div style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '8px 14px',
            borderBottom: '1px solid var(--border-subtle)',
            background: 'rgba(15, 23, 42, 0.5)',
            borderTopLeftRadius: 'var(--radius-md)',
            borderTopRightRadius: 'var(--radius-md)'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <FileText size={15} color="var(--accent-cyan)" />
              <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                RFC 5322 Ingestion Buffer (.eml, .txt, or paste raw headers)
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <input
                type="file"
                ref={fileInputRef}
                onChange={handleFileInput}
                accept=".eml,.txt,.msg"
                style={{ display: 'none' }}
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="cyber-btn cyber-btn-secondary"
                style={{ fontSize: '0.72rem', padding: '4px 10px' }}
              >
                <Upload size={13} />
                <span>Upload .EML</span>
              </button>
              <button
                type="button"
                onClick={() => setRawContent('')}
                className="cyber-btn cyber-btn-secondary"
                style={{ fontSize: '0.72rem', padding: '4px 10px' }}
              >
                <span>Clear</span>
              </button>
            </div>
          </div>

          {/* Raw Textarea */}
          <textarea
            value={rawContent}
            onChange={(e) => setRawContent(e.target.value)}
            placeholder="Paste raw email content with headers (Received, From, Return-Path, Subject) or drop an .eml file here..."
            style={{
              width: '100%',
              minHeight: '140px',
              maxHeight: '260px',
              padding: '12px 14px',
              background: 'transparent',
              border: 'none',
              outline: 'none',
              fontFamily: 'var(--font-mono)',
              fontSize: '0.75rem',
              lineHeight: 1.5,
              color: '#cbd5e1',
              resize: 'vertical'
            }}
          />
        </div>

        {/* Action Trigger Bar */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '10px' }}>
          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
            {rawContent ? `${rawContent.length} bytes loaded in buffer` : 'Awaiting input payload'}
          </span>

          <button
            onClick={onAnalyze}
            disabled={isAnalyzing || !rawContent.trim()}
            className="cyber-btn cyber-btn-primary"
            style={{
              padding: '10px 24px',
              fontSize: '0.9rem',
              opacity: !rawContent.trim() ? 0.5 : 1
            }}
          >
            {isAnalyzing ? (
              <>
                <RefreshCw size={16} className="pulse-animation" />
                <span>Scanning Headers & Hops...</span>
              </>
            ) : (
              <>
                <Play size={16} />
                <span>Run Deep Forensic Analysis</span>
              </>
            )}
          </button>
        </div>
      </div>
    </div>
  );
}
