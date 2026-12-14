/**
 * RFC 5322 Deep Email Header Parser & Multi-Hop Relay Extractor
 * Unfolds headers, extracts structured metadata, tokenizes Received hop chains, and detects routing anomalies.
 */

// Regex for extracting email address and display name
const EMAIL_REGEX = /<([^>]+)>/;
const BARE_EMAIL_REGEX = /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/;
const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g;

/**
 * Unfolds RFC 5322 header lines (handles continuation lines starting with space/tab)
 */
export function unfoldHeaders(rawHeaderText) {
  const unfolded = [];
  const lines = rawHeaderText.split(/\r?\n/);
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if ((line.startsWith(' ') || line.startsWith('\t')) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += ' ' + line.trim();
    } else if (line.trim().length > 0) {
      unfolded.push(line);
    }
  }
  return unfolded;
}

/**
 * Separates raw email string into Header section and Body section
 */
export function splitEmail(rawEmail) {
  if (!rawEmail) return { headersText: '', bodyText: '' };
  
  // RFC 5322 specifies double CRLF or double LF between headers and body
  const crlfIndex = rawEmail.indexOf('\r\n\r\n');
  const lfIndex = rawEmail.indexOf('\n\n');
  
  let splitIndex = -1;
  let delimiterLength = 2;
  
  if (crlfIndex !== -1 && (lfIndex === -1 || crlfIndex < lfIndex)) {
    splitIndex = crlfIndex;
    delimiterLength = 4;
  } else if (lfIndex !== -1) {
    splitIndex = lfIndex;
    delimiterLength = 2;
  }
  
  if (splitIndex !== -1) {
    return {
      headersText: rawEmail.substring(0, splitIndex),
      bodyText: rawEmail.substring(splitIndex + delimiterLength)
    };
  }
  return { headersText: rawEmail, bodyText: '' };
}

/**
 * Parse display name, address, and domain from header string like: "Satya Nadella" <satya@microsoft.com>
 */
export function parseAddress(raw) {
  if (!raw) return { raw: '', name: '', address: '', domain: '' };
  
  let name = '';
  let address = '';
  
  const bracketMatch = raw.match(EMAIL_REGEX);
  if (bracketMatch) {
    address = bracketMatch[1].trim();
    name = raw.replace(bracketMatch[0], '').replace(/["']/g, '').trim();
  } else {
    const bareMatch = raw.match(BARE_EMAIL_REGEX);
    if (bareMatch) {
      address = bareMatch[1].trim();
      name = raw.replace(bareMatch[0], '').replace(/["']/g, '').trim();
    } else {
      address = raw.trim();
    }
  }
  
  const domain = address.includes('@') ? address.split('@')[1].toLowerCase().trim() : '';
  return { raw, name: name || address, address: address.toLowerCase(), domain };
}

/**
 * Parse single Received: header line into structured hop node
 */
export function parseReceivedHeader(rawReceived) {
  // Typical RFC format: from <from_host> (<rdns> [<ip>]) by <by_host> with <protocol> id <id> for <recipient>; <timestamp>
  const parts = rawReceived.split(';');
  const routingSection = parts[0] || '';
  const timestampString = (parts.length > 1 ? parts.slice(1).join(';') : '').trim();

  // Extract IP addresses in this hop
  const ips = routingSection.match(IPV4_REGEX) || [];
  const primaryIp = ips.length > 0 ? ips[0] : null;

  // Extract from host
  const fromMatch = routingSection.match(/from\s+([^\s(]+)/i);
  const fromHost = fromMatch ? fromMatch[1].trim() : 'Unknown';

  // Extract by host
  const byMatch = routingSection.match(/by\s+([^\s(]+)/i);
  const byHost = byMatch ? byMatch[1].trim() : 'Unknown';

  // Extract protocol / with
  const withMatch = routingSection.match(/with\s+([^\s;]+)/i);
  const protocol = withMatch ? withMatch[1].trim() : 'SMTP';

  // Parse timestamp
  let parsedDate = null;
  let timestampMs = 0;
  if (timestampString) {
    parsedDate = new Date(timestampString);
    if (!isNaN(parsedDate.getTime())) {
      timestampMs = parsedDate.getTime();
    }
  }

  return {
    raw: rawReceived,
    fromHost,
    byHost,
    protocol,
    ip: primaryIp,
    timestampString,
    timestampMs,
    date: parsedDate
  };
}

/**
 * Full Email Parsing Engine
 */
export function parseEmail(rawContent) {
  const { headersText, bodyText } = splitEmail(rawContent);
  const unfolded = unfoldHeaders(headersText);
  
  const rawHeadersMap = {};
  const receivedHeaders = [];
  
  unfolded.forEach(line => {
    const colonIdx = line.indexOf(':');
    if (colonIdx > 0) {
      const key = line.substring(0, colonIdx).trim().toLowerCase();
      const value = line.substring(colonIdx + 1).trim();
      
      if (key === 'received') {
        receivedHeaders.push(value);
      } else {
        rawHeadersMap[key] = value;
      }
    }
  });

  // Extract standard RFC 5322 fields
  const from = parseAddress(rawHeadersMap['from'] || '');
  const to = parseAddress(rawHeadersMap['to'] || '');
  const returnPath = parseAddress(rawHeadersMap['return-path'] || '');
  const replyTo = parseAddress(rawHeadersMap['reply-to'] || '');
  const subject = rawHeadersMap['subject'] || '(No Subject)';
  const dateRaw = rawHeadersMap['date'] || '';
  const messageId = rawHeadersMap['message-id'] || '';
  const xMailer = rawHeadersMap['x-mailer'] || rawHeadersMap['user-agent'] || 'Not Specified';
  const xOriginatingIp = rawHeadersMap['x-originating-ip'] || null;
  const authResults = rawHeadersMap['authentication-results'] || '';
  const receivedSpf = rawHeadersMap['received-spf'] || '';
  const dkimSignature = rawHeadersMap['dkim-signature'] || '';
  const contentType = rawHeadersMap['content-type'] || 'text/plain';

  // Tokenize all Received headers and reverse so they are chronological:
  // Hop 1 (Origin Submission) -> Hop 2 -> Hop 3 -> Recipient MX (Final)
  const chronologicalHops = receivedHeaders
    .slice()
    .reverse()
    .map((raw, idx) => {
      const hop = parseReceivedHeader(raw);
      hop.hopNumber = idx + 1;
      return hop;
    });

  // Calculate delays between consecutive hops
  for (let i = 0; i < chronologicalHops.length; i++) {
    if (i === 0) {
      chronologicalHops[i].delaySeconds = 0;
    } else {
      const prev = chronologicalHops[i - 1];
      const curr = chronologicalHops[i];
      if (curr.timestampMs && prev.timestampMs && curr.timestampMs >= prev.timestampMs) {
        curr.delaySeconds = Math.round((curr.timestampMs - prev.timestampMs) / 1000);
      } else {
        curr.delaySeconds = 0;
      }
    }
  }

  // Detect Header-level Anomalies
  const anomalies = [];

  // 1. Display Name Spoofing Check
  const highProfileTargets = [
    'CEO', 'Chief Executive', 'Satya Nadella', 'Tim Cook', 'Sundar Pichai',
    'Executive Office', 'HR Department', 'IT Support', 'Security Team',
    'Microsoft 365', 'Google Workspace', 'Payroll Administrator', 'Finance Director'
  ];
  
  const fromDisplayName = from.name.toLowerCase();
  for (const target of highProfileTargets) {
    if (fromDisplayName.includes(target.toLowerCase())) {
      // Check if domain is legitimate official domain
      const isOfficialDomain = 
        (target.toLowerCase().includes('google') && (from.domain === 'google.com' || from.domain.endsWith('.google.com'))) ||
        (target.toLowerCase().includes('microsoft') && (from.domain === 'microsoft.com' || from.domain.endsWith('.microsoft.com')));

      if (!isOfficialDomain) {
        // If domain doesn't align with expected organization
        const brandWord = target.toLowerCase().split(' ')[0];
        if (!from.domain.includes(brandWord) && !from.domain.includes('corporate') && !from.domain.includes('enterprise')) {
          anomalies.push({
            type: 'DISPLAY_NAME_SPOOF',
            severity: 'HIGH',
            title: 'Display Name Impersonation Detected',
            description: `Sender displays name "${from.name}" but address is "${from.address}". High probability of VIP/Executive spoofing.`
          });
          break;
        }
      }
    }
  }

  // 2. Reply-To Diversion Check
  if (replyTo.address && from.address && replyTo.address !== from.address) {
    const isMajorProvider = replyTo.domain.includes('gmail.com') || replyTo.domain.includes('yahoo.com') || replyTo.domain.includes('outlook.com');
    anomalies.push({
      type: 'REPLY_TO_MISMATCH',
      severity: isMajorProvider ? 'CRITICAL' : 'MEDIUM',
      title: 'Reply-To Address Diverted',
      description: `Incoming mail claims From "${from.address}" but directs replies to "${replyTo.address}". Responses will be siphoned away from the legitimate sender.`
    });
  }

  // 3. Return-Path Mismatch
  if (returnPath.domain && from.domain && returnPath.domain !== from.domain) {
    anomalies.push({
      type: 'RETURN_PATH_MISMATCH',
      severity: 'MEDIUM',
      title: 'Return-Path Domain Misaligned',
      description: `RFC 5322 From domain (${from.domain}) does not match RFC 5321 Return-Path domain (${returnPath.domain}).`
    });
  }

  // 4. Missing or Generic Message-ID
  if (!messageId) {
    anomalies.push({
      type: 'MISSING_MESSAGE_ID',
      severity: 'MEDIUM',
      title: 'Missing RFC 5322 Message-ID',
      description: 'The email is missing standard Message-ID headers, typical of automated phishing mailers and raw socket scripts.'
    });
  }

  // 5. Suspicious X-Mailer or Scripted Client
  const suspiciousMailers = ['phpmailer', 'python', 'smtplib', 'curl', 'massmailer', 'darkmailer', 'sendgrid-exploit', 'supersend'];
  if (suspiciousMailers.some(tool => xMailer.toLowerCase().includes(tool))) {
    anomalies.push({
      type: 'SUSPICIOUS_X_MAILER',
      severity: 'HIGH',
      title: 'Scripted / Mass-Mail Client Detected',
      description: `Email was generated via scripted utility: "${xMailer}". Legitimate corporate mail is typically sent via Outlook, Apple Mail, or Google Workspace.`
    });
  }

  // 6. Relay Delay Anomalies
  const longDelayHop = chronologicalHops.find(h => h.delaySeconds > 300);
  if (longDelayHop) {
    anomalies.push({
      type: 'EXTENDED_RELAY_DELAY',
      severity: 'LOW',
      title: `Transit Latency Spike (${longDelayHop.delaySeconds}s)`,
      description: `Hop #${longDelayHop.hopNumber} experienced a transit delay of ${longDelayHop.delaySeconds} seconds. May indicate greylisting or relay holding.`
    });
  }

  return {
    rawContent,
    headersText,
    bodyText,
    from,
    to,
    returnPath,
    replyTo,
    subject,
    dateRaw,
    messageId,
    xMailer,
    xOriginatingIp,
    authResults,
    receivedSpf,
    dkimSignature,
    contentType,
    rawHeadersMap,
    chronologicalHops,
    anomalies
  };
}
