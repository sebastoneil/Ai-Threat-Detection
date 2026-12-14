import React, { useState, useEffect } from 'react';
import confetti from 'canvas-confetti';
import {
  ShieldAlert,
  Navigation,
  FileCheck2,
  Zap,
  Network,
  Globe,
  SlidersHorizontal,
  Download,
  AlertOctagon,
  Eye,
  EyeOff,
  FolderKanban
} from 'lucide-react';

import { analyzeEmailForensics } from './modules/threatScorer.js';
import { SAMPLE_SCENARIOS } from './data/sampleScenarios.js';

import { Navbar } from './components/Navbar.jsx';
import { EmailIngestor } from './components/EmailIngestor.jsx';
import { ThreatScoreCard } from './components/ThreatScoreCard.jsx';
import { GeoHopMap } from './components/GeoHopMap.jsx';
import { RelayHopTimeline } from './components/RelayHopTimeline.jsx';
import { AuthenticationMatrix } from './components/AuthenticationMatrix.jsx';
import { NlpThreatBreakdown } from './components/NlpThreatBreakdown.jsx';
import { AttributionGraphView } from './components/AttributionGraphView.jsx';
import { DomainAndHeadersView } from './components/DomainAndHeadersView.jsx';
import { ForensicDocketModal } from './components/ForensicDocketModal.jsx';
import { CaseManagerModal } from './components/CaseManagerModal.jsx';
import { SettingsModal } from './components/SettingsModal.jsx';

export default function App() {
  const [selectedScenarioId, setSelectedScenarioId] = useState('bec-wire-transfer');
  const [rawContent, setRawContent] = useState(SAMPLE_SCENARIOS[0].rawContent);
  const [analysis, setAnalysis] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [piiMasking, setPiiMasking] = useState(false);
  const [activeTab, setActiveTab] = useState('overview');

  // Modals
  const [isDocketOpen, setIsDocketOpen] = useState(false);
  const [isCaseManagerOpen, setIsCaseManagerOpen] = useState(false);
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const [geminiKey, setGeminiKey] = useState(() => sessionStorage.getItem('aegismail_gemini_key') || '');

  // Run analysis function
  const runAnalysis = async (contentToAnalyze) => {
    const text = contentToAnalyze !== undefined ? contentToAnalyze : rawContent;
    if (!text || !text.trim()) return;

    setIsAnalyzing(true);
    try {
      // Simulate micro-delay for realistic scanner animation
      await new Promise(r => setTimeout(r, 350));
      const result = await analyzeEmailForensics(text);
      setAnalysis(result);

      // Trigger celebratory confetti if pristine clean
      if (result.severity === 'CLEAN') {
        confetti({
          particleCount: 70,
          spread: 60,
          origin: { y: 0.7 }
        });
      }
    } catch (err) {
      console.error('Forensic analysis error:', err);
    } finally {
      setIsAnalyzing(false);
    }
  };

  // Run on mount
  useEffect(() => {
    runAnalysis(SAMPLE_SCENARIOS[0].rawContent);
  }, []);

  // Handle scenario selection
  const handleSelectScenario = (scenarioId) => {
    const found = SAMPLE_SCENARIOS.find(s => s.id === scenarioId);
    if (found) {
      setSelectedScenarioId(scenarioId);
      setRawContent(found.rawContent);
      runAnalysis(found.rawContent);
    }
  };

  const tabs = [
    { id: 'overview', label: 'Threat Overview', icon: ShieldAlert },
    { id: 'geo-map', label: 'GeoTrace & Relay Hops', icon: Navigation, count: analysis?.trajectoryData?.trajectory?.length },
    { id: 'protocol-auth', label: 'SPF / DKIM / DMARC', icon: FileCheck2 },
    { id: 'nlp-links', label: 'NLP & Payload Cues', icon: Zap },
    { id: 'attribution-graph', label: 'Attribution Graph', icon: Network },
    { id: 'headers-whois', label: 'Headers & WHOIS', icon: Globe }
  ];

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      {/* Top Cyber Navigation Bar */}
      <Navbar
        onSelectScenario={handleSelectScenario}
        scenarios={SAMPLE_SCENARIOS}
        selectedScenarioId={selectedScenarioId}
        piiMasking={piiMasking}
        setPiiMasking={setPiiMasking}
        onOpenDocket={() => setIsDocketOpen(true)}
        onOpenCaseManager={() => setIsCaseManagerOpen(true)}
        onOpenSettings={() => setIsSettingsOpen(true)}
        isAnalyzing={isAnalyzing}
      />

      {/* Main Workspace Container */}
      <main style={{ maxWidth: '1440px', margin: '0 auto', width: '100%', padding: '0 20px 40px 20px', flex: 1 }}>
        {/* Email Ingestor & Benchmark Selector */}
        <EmailIngestor
          rawContent={rawContent}
          setRawContent={setRawContent}
          onAnalyze={() => runAnalysis(rawContent)}
          isAnalyzing={isAnalyzing}
          scenarios={SAMPLE_SCENARIOS}
          selectedScenarioId={selectedScenarioId}
          onSelectScenario={handleSelectScenario}
        />

        {/* Forensic Results Section */}
        {analysis && (
          <div>
            {/* Top Threat Score & Verdict Card */}
            <div style={{ marginBottom: '20px' }}>
              <ThreatScoreCard analysis={analysis} piiMasking={piiMasking} />
            </div>

            {/* Navigation Tabs Bar */}
            <div style={{
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              overflowX: 'auto',
              borderBottom: '1px solid var(--border-subtle)',
              paddingBottom: '12px',
              marginBottom: '20px'
            }}>
              {tabs.map((tab) => {
                const Icon = tab.icon;
                const isActive = activeTab === tab.id;

                return (
                  <button
                    key={tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '8px',
                      padding: '9px 16px',
                      borderRadius: 'var(--radius-md)',
                      background: isActive ? 'rgba(0, 240, 255, 0.12)' : 'rgba(15, 23, 42, 0.5)',
                      border: isActive ? '1px solid var(--accent-cyan)' : '1px solid var(--border-subtle)',
                      color: isActive ? '#ffffff' : 'var(--text-secondary)',
                      fontSize: '0.84rem',
                      fontWeight: isActive ? 700 : 500,
                      cursor: 'pointer',
                      outline: 'none',
                      whiteSpace: 'nowrap',
                      transition: 'all 0.2s',
                      boxShadow: isActive ? '0 0 14px rgba(0, 240, 255, 0.2)' : 'none'
                    }}
                  >
                    <Icon size={16} color={isActive ? '#00f0ff' : 'currentColor'} />
                    <span>{tab.label}</span>
                    {tab.count !== undefined && (
                      <span className="badge badge-cyan" style={{ fontSize: '0.65rem', padding: '1px 5px' }}>
                        {tab.count}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

            {/* Tab Views */}
            {activeTab === 'overview' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                <GeoHopMap trajectoryData={analysis.trajectoryData} originData={analysis.originData} />
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))', gap: '20px' }}>
                  <AuthenticationMatrix authAnalysis={analysis.authAnalysis} parsedEmail={analysis.parsedEmail} piiMasking={piiMasking} />
                  <NlpThreatBreakdown nlpAnalysis={analysis.nlpAnalysis} bodyText={analysis.parsedEmail.bodyText} piiMasking={piiMasking} />
                </div>
                <RelayHopTimeline trajectoryData={analysis.trajectoryData} />
              </div>
            )}

            {activeTab === 'geo-map' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                <GeoHopMap trajectoryData={analysis.trajectoryData} originData={analysis.originData} />
                <RelayHopTimeline trajectoryData={analysis.trajectoryData} />
              </div>
            )}

            {activeTab === 'protocol-auth' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                <AuthenticationMatrix authAnalysis={analysis.authAnalysis} parsedEmail={analysis.parsedEmail} piiMasking={piiMasking} />
                <DomainAndHeadersView domainAnalysis={analysis.domainAnalysis} parsedEmail={analysis.parsedEmail} piiMasking={piiMasking} />
              </div>
            )}

            {activeTab === 'nlp-links' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                <NlpThreatBreakdown nlpAnalysis={analysis.nlpAnalysis} bodyText={analysis.parsedEmail.bodyText} piiMasking={piiMasking} />
              </div>
            )}

            {activeTab === 'attribution-graph' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                <AttributionGraphView attribution={analysis.attribution} />
              </div>
            )}

            {activeTab === 'headers-whois' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                <DomainAndHeadersView domainAnalysis={analysis.domainAnalysis} parsedEmail={analysis.parsedEmail} piiMasking={piiMasking} />
              </div>
            )}
          </div>
        )}
      </main>

      {/* Footer */}
      <footer style={{
        borderTop: '1px solid var(--border-subtle)',
        padding: '18px 24px',
        fontSize: '0.74rem',
        color: 'var(--text-muted)',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: '12px',
        background: '#04070c'
      }} className="no-print">
        <div>
          <strong>AegisMail Forensic AI Platform</strong> • Built for Cybersecurity CIRT, Fraud Investigators & Law Enforcement Support
        </div>
        <div style={{ display: 'flex', gap: '16px' }}>
          <span>Standards: RFC 5322 / RFC 7208 / RFC 6376 / RFC 7489</span>
          <span>•</span>
          <span>MITRE ATT&CK v15</span>
          <span>•</span>
          <span>NIST SP 800-86</span>
        </div>
      </footer>

      {/* Modals */}
      <ForensicDocketModal
        isOpen={isDocketOpen}
        onClose={() => setIsDocketOpen(false)}
        analysis={analysis}
        piiMasking={piiMasking}
      />

      <CaseManagerModal
        isOpen={isCaseManagerOpen}
        onClose={() => setIsCaseManagerOpen(false)}
        currentAnalysis={analysis}
      />

      <SettingsModal
        isOpen={isSettingsOpen}
        onClose={() => setIsSettingsOpen(false)}
        geminiKey={geminiKey}
        setGeminiKey={setGeminiKey}
      />
    </div>
  );
}
