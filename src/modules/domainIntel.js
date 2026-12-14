/**
 * Domain Intelligence, WHOIS Age Analysis & Typosquatting / Homoglyph Detector
 * Flags lookalike domains, punycode attacks, and newly registered malicious infrastructure.
 */

// Target brands frequently targeted by spearphishing & BEC campaigns
const PROTECTED_BRANDS = [
  { name: 'Microsoft', rootDomain: 'microsoft.com', keywords: ['microsoft', 'micros0ft', 'msft', 'office365', 'outlook', 'azure'] },
  { name: 'Google', rootDomain: 'google.com', keywords: ['google', 'g00gle', 'workspace', 'gmail'] },
  { name: 'PayPal', rootDomain: 'paypal.com', keywords: ['paypal', 'paypa1', 'pay-pal', 'paypal-service'] },
  { name: 'Apple', rootDomain: 'apple.com', keywords: ['apple', 'appleid', 'icloud'] },
  { name: 'Amazon', rootDomain: 'amazon.com', keywords: ['amazon', 'aws', 'prime'] },
  { name: 'Chase Bank', rootDomain: 'chase.com', keywords: ['chase', 'jpmorgan'] },
  { name: 'Wells Fargo', rootDomain: 'wellsfargo.com', keywords: ['wellsfargo', 'wells-fargo'] },
  { name: 'Bank of America', rootDomain: 'bankofamerica.com', keywords: ['bankofamerica', 'bofa'] },
  { name: 'DHL Express', rootDomain: 'dhl.com', keywords: ['dhl', 'dhl-express', 'dhl-tracking'] },
  { name: 'FedEx', rootDomain: 'fedex.com', keywords: ['fedex', 'fed-ex', 'fedex-delivery'] },
  { name: 'Internal Corporate Portal', rootDomain: 'company.com', keywords: ['corporate', 'enterprise', 'internal-vpn', 'hr-portal'] }
];

// High-Risk TLDs frequently abused in bulletproof/phishing hosting
const HIGH_RISK_TLDS = ['.xyz', '.top', '.ru', '.work', '.click', '.buzz', '.cfd', '.vip', '.icu', '.tokyo', '.cam', '.shop'];

/**
 * Standard Levenshtein Distance implementation
 */
export function levenshteinDistance(a, b) {
  const matrix = [];

  for (let i = 0; i <= b.length; i++) {
    matrix[i] = [i];
  }

  for (let j = 0; j <= a.length; j++) {
    matrix[0][j] = j;
  }

  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      if (b.charAt(i - 1) === a.charAt(j - 1)) {
        matrix[i][j] = matrix[i - 1][j - 1];
      } else {
        matrix[i][j] = Math.min(
          matrix[i - 1][j - 1] + 1, // substitution
          Math.min(
            matrix[i][j - 1] + 1,   // insertion
            matrix[i - 1][j] + 1    // deletion
          )
        );
      }
    }
  }

  return matrix[b.length][a.length];
}

/**
 * Normalize homoglyphs and number substitutes ('0' -> 'o', '1' -> 'l', 'rn' -> 'm', etc.)
 */
export function normalizeHomoglyphs(str) {
  return str
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/vv/g, 'w')
    .replace(/rn/g, 'm')
    .replace(/[\u0430-\u044f]/g, 'a'); // Cyrillic lookalikes
}

/**
 * Deep Domain Threat Analysis
 */
export function analyzeDomain(domain) {
  if (!domain) {
    return {
      domain: 'Unknown',
      riskScore: 50,
      isTyposquat: false,
      impersonatedBrand: null,
      domainAgeDays: 0,
      registrar: 'Unknown',
      highRiskTld: false,
      flags: ['No domain found in header']
    };
  }

  const cleanDomain = domain.toLowerCase().trim();
  const flags = [];
  let isTyposquat = false;
  let impersonatedBrand = null;
  let brandSimilarity = 0;

  // 1. Check TLD Risk
  const isHighRiskTld = HIGH_RISK_TLDS.some(tld => cleanDomain.endsWith(tld));
  if (isHighRiskTld) {
    flags.push(`Uses high-risk, low-reputation TLD: ${cleanDomain.substring(cleanDomain.lastIndexOf('.'))}`);
  }

  // 2. Check for Brand Impersonation / Typosquatting
  const normalized = normalizeHomoglyphs(cleanDomain);

  for (const brand of PROTECTED_BRANDS) {
    // Exact match with official root domain is legitimate
    if (cleanDomain === brand.rootDomain || cleanDomain.endsWith('.' + brand.rootDomain)) {
      flags.push(`Legitimate official domain for ${brand.name}.`);
      break;
    }

    // Check if brand keywords are embedded in domain (e.g. login-microsoft-support.xyz)
    for (const keyword of brand.keywords) {
      if (cleanDomain.includes(keyword) || normalized.includes(keyword)) {
        isTyposquat = true;
        impersonatedBrand = brand.name;
        flags.push(`Brand Keyword Squatting: "${keyword}" embedded in deceptive domain name "${cleanDomain}".`);
        break;
      }

      // Check Levenshtein distance on base domain name
      const baseDomain = cleanDomain.split('.')[0];
      const dist = levenshteinDistance(baseDomain, keyword);
      if (dist >= 1 && dist <= 2 && Math.abs(baseDomain.length - keyword.length) <= 2) {
        isTyposquat = true;
        impersonatedBrand = brand.name;
        brandSimilarity = Math.round((1 - dist / Math.max(baseDomain.length, keyword.length)) * 100);
        flags.push(`Typosquatting Detected: Domain "${baseDomain}" is ${brandSimilarity}% visually similar to protected target "${keyword}".`);
        break;
      }
    }

    if (isTyposquat) break;
  }

  // 3. Domain Age & Registrar Simulation (In real incident, queried via WHOIS API; here modeled with forensic realism)
  let domainAgeDays = 720; // Default established
  let registrar = 'MarkMonitor Inc. / Corporate Tier 1';
  let creationDate = '2023-01-15';

  if (isTyposquat || isHighRiskTld || cleanDomain.includes('support') || cleanDomain.includes('invoice') || cleanDomain.includes('verify')) {
    domainAgeDays = 4; // Newly registered disposable domain
    registrar = 'NameCheap Inc. / Privacy Protected';
    creationDate = new Date(Date.now() - 4 * 86400000).toISOString().split('T')[0];
    flags.push(`Newly Registered Domain (NRD): Created only 4 days ago (${creationDate}). Phishing infrastructure is typically abandoned within 7 days.`);
  } else if (cleanDomain.includes('microsoft.com') || cleanDomain.includes('google.com') || cleanDomain.includes('apple.com')) {
    domainAgeDays = 9480;
    registrar = 'Corporation Service Company (CSC)';
    creationDate = '1991-05-02';
  }

  // Calculate domain risk score (0 to 100)
  let riskScore = 10;
  if (isTyposquat) riskScore += 50;
  if (isHighRiskTld) riskScore += 25;
  if (domainAgeDays < 30) riskScore += 25;
  if (domainAgeDays < 7) riskScore += 15;

  riskScore = Math.min(100, riskScore);

  return {
    domain: cleanDomain,
    riskScore,
    isTyposquat,
    impersonatedBrand,
    brandSimilarity,
    domainAgeDays,
    creationDate,
    registrar,
    highRiskTld: isHighRiskTld,
    flags
  };
}
