/**
 * NLP Threat Detection, Social Engineering Analyzer & Link / Attachment Inspector
 * Detects urgency cues, financial BEC patterns, credential harvesting, URL deception, and maps MITRE ATT&CK techniques.
 */

// Lexicons for social engineering and behavioral manipulation
const URGENCY_LEXICON = [
  'urgent', 'urgently', 'immediately', 'immediate action', 'action required',
  'account suspended', 'suspended immediately', 'final notice', 'within 24 hours',
  'within 12 hours', 'expires today', 'time sensitive', 'critical security notice',
  'strictly confidential', 'do not delay', 'failure to comply', 'legal penalties'
];

const FINANCIAL_BEC_LEXICON = [
  'wire transfer', 'swift', 'iban', 'routing number', 'bank account details',
  'ach payment', 'payment diversion', 'update direct deposit', 'payroll change',
  'pending invoice', 'overdue payment', 'confidential acquisition', 'gift cards',
  'remittance advice', 'vendor payment update', 'w-2 form', 'tax refund'
];

const CREDENTIAL_HARVEST_LEXICON = [
  'password expired', 'reset password', 'verify your account', 'reactivate account',
  'keep your password', 'security checkpoint', 'microsoft 365 authentication',
  'quarantine message release', 'storage quota exceeded', 'scan qr code',
  'sign in to view document', 'session terminated', 'identity confirmation'
];

const COERCION_LEXICON = [
  'law enforcement', 'subpoena', 'legal investigation', 'warrant', 'disciplinary action',
  'employment termination', 'internal audit', 'do not mention to anyone', 'keep this private'
];

/**
 * Extract and analyze all URLs found in the email text/HTML
 */
export function analyzeUrls(text, headers) {
  const urlRegex = /(https?:\/\/[^\s<>"']+)/gi;
  const rawUrls = (text || '').match(urlRegex) || [];
  const uniqueUrls = Array.from(new Set(rawUrls));

  const linkAnomalies = [];
  const inspectedLinks = [];

  // Check for anchor text mismatch in HTML if present: <a href="TARGET">LABEL</a>
  const anchorTagRegex = /<a\s+[^>]*href=["']([^"']+)["'][^>]*>(.*?)<\/a>/gi;
  let anchorMatch;
  while ((anchorMatch = anchorTagRegex.exec(text || '')) !== null) {
    const href = anchorMatch[1].trim();
    const label = anchorMatch[2].replace(/<[^>]+>/g, '').trim();

    // If label looks like a URL but href goes elsewhere
    if (label.startsWith('http://') || label.startsWith('https://') || label.includes('.com') || label.includes('.org')) {
      const labelDomain = label.replace(/https?:\/\//, '').split('/')[0].toLowerCase();
      const hrefDomain = href.replace(/https?:\/\//, '').split('/')[0].toLowerCase();

      if (labelDomain !== hrefDomain && !hrefDomain.includes(labelDomain)) {
        linkAnomalies.push({
          type: 'ANCHOR_TEXT_MISMATCH',
          severity: 'CRITICAL',
          label,
          href,
          description: `Deceptive Hyperlink: Label claims to lead to "${label}" but actual link routes to "${href}". Classic credential theft tactic.`
        });
      }
    }
  }

  // Inspect each unique URL
  uniqueUrls.forEach(url => {
    let urlRisk = 10;
    const flags = [];

    // Check for raw IP address in URL: http://192.0.2.1/login
    if (/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)) {
      urlRisk += 60;
      flags.push('Raw IP Address used instead of reputable hostname.');
      linkAnomalies.push({
        type: 'RAW_IP_URL',
        severity: 'HIGH',
        url,
        description: `Direct IP URL detected: "${url}". Attackers use raw IPs to bypass DNS reputation filtering.`
      });
    }

    // Check for URL shorteners
    const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'ow.ly'];
    if (shorteners.some(s => url.includes(s))) {
      urlRisk += 35;
      flags.push('URL Shortener disguises true target destination.');
    }

    // Check for suspicious words in path
    const phishKeywords = ['login', 'signin', 'auth', 'verify', 'update', 'secure', 'account', 'invoice', 'webscr'];
    if (phishKeywords.some(k => url.toLowerCase().includes(k))) {
      urlRisk += 20;
      flags.push('URL path contains authentication / financial harvesting keywords.');
    }

    inspectedLinks.push({
      url,
      riskScore: Math.min(100, urlRisk),
      flags
    });
  });

  return {
    totalLinksFound: uniqueUrls.length,
    inspectedLinks,
    linkAnomalies
  };
}

/**
 * Scan for Suspicious Attachments and Multipart Headers
 */
export function analyzeAttachments(rawEmail, body) {
  const attachments = [];
  const flags = [];

  // Match filename="xyz" or filename=xyz in Content-Disposition or Content-Type
  const filenameRegex = /filename=["']?([^"';\r\n]+)["']?/gi;
  let match;
  while ((match = filenameRegex.exec(rawEmail || '')) !== null) {
    const filename = match[1].trim();
    if (filename && !attachments.some(a => a.filename === filename)) {
      const lower = filename.toLowerCase();
      let riskLevel = 'LOW';
      let riskNote = 'Standard attachment format.';

      // Double Extension Check (e.g. Invoice_2026.pdf.exe)
      if (/\.[a-z0-9]{2,4}\.(exe|scr|vbs|bat|cmd|hta|pif|js)$/i.test(lower)) {
        riskLevel = 'CRITICAL';
        riskNote = 'Double Extension Exploit: File disguises executable payload as a document.';
        flags.push(`Executable disguise in attachment: "${filename}"`);
      } else if (/\.(exe|scr|vbs|bat|hta|iso|img|jar)$/i.test(lower)) {
        riskLevel = 'CRITICAL';
        riskNote = 'Direct binary or script execution attachment.';
        flags.push(`Executable binary attachment: "${filename}"`);
      } else if (/\.(docm|xlsm|pptm|dotm)$/i.test(lower)) {
        riskLevel = 'HIGH';
        riskNote = 'Macro-enabled Office document. High threat for VBA dropper scripts.';
        flags.push(`Macro-enabled Office document: "${filename}"`);
      } else if (/\.(zip|7z|rar|tar\.gz)$/i.test(lower)) {
        riskLevel = 'MEDIUM';
        riskNote = 'Archive container. Often used to evade gateway antivirus inspection.';
      }

      attachments.push({
        filename,
        riskLevel,
        riskNote
      });
    }
  }

  return {
    attachments,
    hasHighRiskAttachment: attachments.some(a => a.riskLevel === 'CRITICAL' || a.riskLevel === 'HIGH'),
    flags
  };
}

/**
 * Full NLP & Social Engineering Threat Analysis Engine
 */
export function analyzeEmailContent(parsedEmail) {
  const { subject = '', bodyText = '', rawContent = '', rawHeadersMap = {} } = parsedEmail;
  const fullText = `${subject}\n\n${bodyText}`.toLowerCase();

  // 1. Urgency Analysis
  const detectedUrgencyTerms = URGENCY_LEXICON.filter(term => fullText.includes(term));
  const urgencyScore = Math.min(100, detectedUrgencyTerms.length * 25);

  // 2. Financial & BEC Pattern Analysis
  const detectedFinancialTerms = FINANCIAL_BEC_LEXICON.filter(term => fullText.includes(term));
  const financialScore = Math.min(100, detectedFinancialTerms.length * 30);

  // 3. Credential Harvesting Pattern Analysis
  const detectedCredentialTerms = CREDENTIAL_HARVEST_LEXICON.filter(term => fullText.includes(term));
  const credentialScore = Math.min(100, detectedCredentialTerms.length * 28);

  // 4. Coercion & Pressure Analysis
  const detectedCoercionTerms = COERCION_LEXICON.filter(term => fullText.includes(term));
  const coercionScore = Math.min(100, detectedCoercionTerms.length * 35);

  // 5. URL Forensics
  const urlAnalysis = analyzeUrls(parsedEmail.bodyText, rawHeadersMap);

  // 6. Attachment Forensics
  const attachmentAnalysis = analyzeAttachments(rawContent, bodyText);

  // Overall NLP Threat Index (0-100)
  const compositeNlpScore = Math.min(100, Math.round(
    (urgencyScore * 0.25) +
    (financialScore * 0.35) +
    (credentialScore * 0.30) +
    (coercionScore * 0.10)
  ));

  // Determine MITRE ATT&CK Techniques Triggered
  const mitreTechniques = [];

  if (attachmentAnalysis.hasHighRiskAttachment) {
    mitreTechniques.push({
      id: 'T1566.001',
      name: 'Spearphishing Attachment',
      phase: 'Initial Access',
      description: 'Threat actor sends malicious file attachments to execute code upon opening.'
    });
  }

  if (urlAnalysis.totalLinksFound > 0 && (urlAnalysis.linkAnomalies.length > 0 || credentialScore > 40)) {
    mitreTechniques.push({
      id: 'T1566.002',
      name: 'Spearphishing Link',
      phase: 'Initial Access',
      description: 'Adversary leverages deceptive URLs to route victim to credential harvesting phishkits.'
    });
  }

  if (financialScore > 50 || detectedFinancialTerms.length >= 2) {
    mitreTechniques.push({
      id: 'T1656',
      name: 'Impersonation (BEC)',
      phase: 'Defense Evasion',
      description: 'Adversary poses as executive or authorized vendor to execute fraudulent payment diversion.'
    });
  }

  if (detectedUrgencyTerms.length >= 2 || coercionScore > 30) {
    mitreTechniques.push({
      id: 'T1204',
      name: 'User Execution: Social Engineering',
      phase: 'Execution',
      description: 'Adversary manufactures psychological urgency to compel recipient to bypass standard verification.'
    });
  }

  return {
    urgencyScore,
    financialScore,
    credentialScore,
    coercionScore,
    compositeNlpScore,
    detectedUrgencyTerms,
    detectedFinancialTerms,
    detectedCredentialTerms,
    detectedCoercionTerms,
    urlAnalysis,
    attachmentAnalysis,
    mitreTechniques
  };
}
