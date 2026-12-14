import React, { useState } from 'react';
import { X, Sparkles, Key, Shield, Check, Info } from 'lucide-react';

export function SettingsModal({ isOpen, onClose, geminiKey, setGeminiKey }) {
  const [keyInput, setKeyInput] = useState(geminiKey || '');
  const [saved, setSaved] = useState(false);

  if (!isOpen) return null;

  const handleSave = (e) => {
    e.preventDefault();
    setGeminiKey(keyInput.trim());
    sessionStorage.setItem('aegismail_gemini_key', keyInput.trim());
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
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
        maxWidth: '560px',
        background: '#0b111e',
        border: '1px solid rgba(0, 240, 255, 0.3)',
        padding: '24px',
        position: 'relative'
      }}>
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          borderBottom: '1px solid var(--border-subtle)',
          paddingBottom: '12px',
          marginBottom: '16px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Sparkles size={18} color="#00f0ff" />
            <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#fff' }}>
              Intelligence Cores & AI Configuration
            </h3>
          </div>
          <button
            onClick={onClose}
            style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}
          >
            <X size={18} />
          </button>
        </div>

        <form onSubmit={handleSave}>
          <div style={{
            background: 'rgba(0, 240, 255, 0.06)',
            border: '1px solid rgba(0, 240, 255, 0.2)',
            borderRadius: 'var(--radius-md)',
            padding: '12px',
            fontSize: '0.78rem',
            color: 'var(--text-secondary)',
            marginBottom: '16px',
            display: 'flex',
            alignItems: 'flex-start',
            gap: '10px'
          }}>
            <Info size={18} color="#00f0ff" style={{ marginTop: '2px', flexShrink: 0 }} />
            <div>
              <strong style={{ color: '#fff' }}>Dual Intelligence Core Architecture:</strong>
              <div style={{ marginTop: '2px' }}>
                AegisMail features an autonomous, offline RFC forensic engine, Levenshtein typosquatting scanner, and IP geolocation database that operates 100% in-browser with zero API keys required.
              </div>
            </div>
          </div>

          <div style={{ marginBottom: '16px' }}>
            <label style={{ fontSize: '0.78rem', fontWeight: 600, color: '#fff', display: 'block', marginBottom: '6px' }}>
              Optional Google Gemini API Key:
            </label>
            <div style={{ position: 'relative' }}>
              <Key size={16} style={{ position: 'absolute', left: '10px', top: '10px', color: 'var(--text-muted)' }} />
              <input
                type="password"
                placeholder="AIzaSy... (Leave blank to use autonomous core)"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                style={{
                  width: '100%',
                  padding: '8px 12px 8px 34px',
                  background: '#070b13',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-md)',
                  color: '#fff',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.8rem',
                  outline: 'none'
                }}
              />
            </div>
            <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: '4px', display: 'block' }}>
              Enables real-time generative threat narratives and adversary behavioral profiling using Gemini 2.0 / 1.5 Flash.
            </span>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
            <button
              type="button"
              onClick={onClose}
              className="cyber-btn cyber-btn-secondary"
              style={{ fontSize: '0.8rem' }}
            >
              Close
            </button>
            <button
              type="submit"
              className="cyber-btn cyber-btn-primary"
              style={{ fontSize: '0.8rem' }}
            >
              {saved ? (
                <>
                  <Check size={14} />
                  <span>Saved!</span>
                </>
              ) : (
                <span>Save Key</span>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
