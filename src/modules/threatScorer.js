/**
 * Master Threat Scoring & Forensic Intelligence Orchestrator
 * Integrates all forensic modules to compute composite risk scores, verdicts, and MITRE ATT&CK profiles.
 */

import { generateEvidenceFingerprint } from './cryptoEvidence.js';
import { parseEmail } from './headerParser.js';
import { validateAuthentication } from './authValidator.js';
import { extractOriginatingIp, buildHopTrajectory } from './geoTracer.js';
import { analyzeDomain } from './domainIntel.js';
import { analyzeEmailContent } from './nlpThreatEngine.js';
import { buildAttributionGraph } from './attributionGraph.js';

export async function analyzeEmailForensics(rawEmailContent) {
  // 1. Generate Cryptographic Hashes for Chain of Custody
  const evidence = await generateEvidenceFingerprint(rawEmailContent);

  // 2. Parse RFC 5322 Headers & Received Chains
  const parsedEmail = parseEmail(rawEmailContent);

  // 3. Validate Authentication (SPF, DKIM, DMARC, Domain Alignment)
  const authAnalysis = validateAuthentication(parsedEmail);

  // 4. Extract Earliest Public Origin IP & Multi-Hop Trajectory
  const originData = extractOriginatingIp(parsedEmail);
  const trajectoryData = buildHopTrajectory(parsedEmail);

  // 5. Deep Domain & Brand Impersonation Intel
  const domainAnalysis = analyzeDomain(parsedEmail.from.domain);

  // 6. NLP Content, Deceptive Links & Attachment Threat Analysis
  const nlpAnalysis = analyzeEmailContent(parsedEmail);

  // 7. Calculate Comprehensive Threat Risk Score (0 - 100)
  let rawScore = 0;

  // Header & Protocol Anomalies (Max 35)
  if (parsedEmail.anomalies.some(a => a.type === 'DISPLAY_NAME_SPOOF')) rawScore += 25;
  if (parsedEmail.anomalies.some(a => a.type === 'REPLY_TO_MISMATCH')) rawScore += 30;
  if (parsedEmail.anomalies.some(a => a.type === 'RETURN_PATH_MISMATCH')) rawScore += 15;
  if (parsedEmail.anomalies.some(a => a.type === 'SUSPICIOUS_X_MAILER')) rawScore += 20;

  // Authentication Failures (Max 30)
  if (authAnalysis.dmarc.status === 'fail') rawScore += 25;
  if (authAnalysis.spf.status === 'fail') rawScore += 20;
  else if (authAnalysis.spf.status === 'softfail') rawScore += 10;
  if (authAnalysis.dkim.status === 'fail') rawScore += 20;

  // Domain Threat & Typosquatting (Max 35)
  if (domainAnalysis.isTyposquat) rawScore += 35;
  if (domainAnalysis.domainAgeDays < 30) rawScore += 20;
  if (domainAnalysis.highRiskTld) rawScore += 15;

  // Geolocation & Infrastructure Risks (Max 25)
  if (originData.geo.connectionType === 'DATACENTER_BULLETPROOF') rawScore += 30;
  if (originData.geo.connectionType === 'TOR_EXIT_NODE') rawScore += 35;
  if (originData.geo.connectionType === 'COMMERCIAL_VPN') rawScore += 15;

  // NLP Content & Social Engineering (Max 30)
  if (nlpAnalysis.financialScore > 40) rawScore += 25;
  if (nlpAnalysis.credentialScore > 40) rawScore += 25;
  if (nlpAnalysis.urgencyScore > 50) rawScore += 15;

  // Malicious Links & Weaponized Attachments (Max 40)
  if (nlpAnalysis.urlAnalysis.linkAnomalies.some(a => a.type === 'ANCHOR_TEXT_MISMATCH')) rawScore += 35;
  if (nlpAnalysis.urlAnalysis.linkAnomalies.some(a => a.type === 'RAW_IP_URL')) rawScore += 25;
  if (nlpAnalysis.attachmentAnalysis.hasHighRiskAttachment) rawScore += 40;

  // Handle authentic corporate authentication vs compromised account BEC
  const hasPaymentDiversion = nlpAnalysis.financialScore > 40;
  if (authAnalysis.domainAlignment.isFullyAligned && authAnalysis.dmarc.status === 'pass') {
    if (hasPaymentDiversion) {
      // Hijacked internal account sending payment redirection!
      rawScore += 45;
    } else {
      rawScore = Math.max(0, rawScore - 30);
    }
  }

  // Normalize final score between 5 and 100
  const overallRiskScore = Math.min(100, Math.max(rawScore > 10 ? 12 : 5, rawScore));

  // Determine Severity Level
  let severity = 'LOW';
  let severityColor = 'var(--accent-green)';
  if (overallRiskScore >= 75) {
    severity = 'CRITICAL';
    severityColor = 'var(--accent-red)';
  } else if (overallRiskScore >= 55) {
    severity = 'HIGH';
    severityColor = 'var(--accent-red)';
  } else if (overallRiskScore >= 30) {
    severity = 'MEDIUM';
    severityColor = 'var(--accent-amber)';
  } else {
    severity = 'CLEAN';
    severityColor = 'var(--accent-green)';
  }

  // Determine Primary Threat Classification
  let primaryClassification = 'Legitimate Enterprise Email';
  if (nlpAnalysis.attachmentAnalysis.hasHighRiskAttachment) {
    primaryClassification = 'Malware / Trojan Delivery Exploit';
  } else if (nlpAnalysis.financialScore > 40 && (parsedEmail.anomalies.some(a => a.type === 'REPLY_TO_MISMATCH') || parsedEmail.anomalies.some(a => a.type === 'DISPLAY_NAME_SPOOF'))) {
    primaryClassification = 'Business Email Compromise (BEC Wire Fraud)';
  } else if (hasPaymentDiversion && authAnalysis.dmarc.status === 'pass') {
    primaryClassification = 'Compromised M365 Account (Vendor Payment Diversion)';
  } else if (domainAnalysis.isTyposquat || nlpAnalysis.credentialScore > 40 || nlpAnalysis.urlAnalysis.linkAnomalies.length > 0) {
    primaryClassification = 'Credential Harvesting Phishing';
  } else if (parsedEmail.anomalies.some(a => a.type === 'DISPLAY_NAME_SPOOF')) {
    primaryClassification = 'Executive / Brand Impersonation';
  } else if (overallRiskScore >= 50) {
    primaryClassification = 'Suspicious Infrastructure / Spoofed Mail';
  }

  // 8. Build Threat Actor & Attribution Graph
  const attribution = buildAttributionGraph({
    parsedEmail,
    originData,
    domainAnalysis,
    authAnalysis,
    nlpAnalysis,
    overallRiskScore
  });

  return {
    evidence,
    parsedEmail,
    authAnalysis,
    originData,
    trajectoryData,
    domainAnalysis,
    nlpAnalysis,
    overallRiskScore,
    severity,
    severityColor,
    primaryClassification,
    attribution,
    analyzedAt: new Date().toISOString()
  };
}
