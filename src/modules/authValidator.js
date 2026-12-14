/**
 * SPF, DKIM, and DMARC Authentication Validator & Domain Alignment Engine
 * Checks protocol conformance, domain alignment, and policy enforcement.
 */

export function validateAuthentication(parsedEmail) {
  const { authResults = '', receivedSpf = '', dkimSignature = '', from = {}, returnPath = {} } = parsedEmail;
  const fromDomain = from.domain || '';
  const returnPathDomain = returnPath.domain || '';

  // 1. SPF Analysis
  let spfStatus = 'none';
  let spfDetail = 'No SPF verification records found in headers';
  let spfSenderIp = null;
  let spfAuthorizedDomain = null;

  const combinedAuth = `${authResults} ${receivedSpf}`.toLowerCase();

  // Extract designated IP from SPF if present
  const ipMatch = combinedAuth.match(/client-ip=([0-9.]+)/) || combinedAuth.match(/sender\s+ip\s+is\s+([0-9.]+)/);
  if (ipMatch) {
    spfSenderIp = ipMatch[1];
  }

  if (combinedAuth.includes('spf=pass') || receivedSpf.toLowerCase().startsWith('pass')) {
    spfStatus = 'pass';
    spfDetail = 'Sender IP is explicitly authorized in the domain SPF TXT record.';
  } else if (combinedAuth.includes('spf=fail') || receivedSpf.toLowerCase().startsWith('fail')) {
    spfStatus = 'fail';
    spfDetail = 'CRITICAL: Sender IP is NOT authorized by domain SPF record (-all). High spoofing likelihood.';
  } else if (combinedAuth.includes('spf=softfail') || receivedSpf.toLowerCase().startsWith('softfail')) {
    spfStatus = 'softfail';
    spfDetail = 'WARNING: Sender IP is not listed, domain owner configured transition (~all).';
  } else if (combinedAuth.includes('spf=neutral') || receivedSpf.toLowerCase().startsWith('neutral')) {
    spfStatus = 'neutral';
    spfDetail = 'Domain SPF record does not evaluate IP validity (?all).';
  } else if (combinedAuth.includes('spf=temperror') || combinedAuth.includes('spf=permerror')) {
    spfStatus = 'error';
    spfDetail = 'Syntax error or DNS timeout during SPF record lookup.';
  }

  // SPF Alignment: Does Return-Path domain match From domain?
  const spfAligned = Boolean(fromDomain && returnPathDomain && (fromDomain === returnPathDomain || returnPathDomain.endsWith('.' + fromDomain)));

  // 2. DKIM Analysis
  let dkimStatus = 'none';
  let dkimDetail = 'No valid DKIM-Signature header present on message.';
  let dkimDomain = null;
  let dkimSelector = null;

  if (dkimSignature) {
    const dMatch = dkimSignature.match(/d=([^;\s]+)/i);
    const sMatch = dkimSignature.match(/s=([^;\s]+)/i);
    if (dMatch) dkimDomain = dMatch[1].toLowerCase().trim();
    if (sMatch) dkimSelector = sMatch[1].trim();

    if (combinedAuth.includes('dkim=pass')) {
      dkimStatus = 'pass';
      dkimDetail = `Valid cryptographic signature verified for domain "${dkimDomain}".`;
    } else if (combinedAuth.includes('dkim=fail')) {
      dkimStatus = 'fail';
      dkimDetail = 'Cryptographic signature verification failed! Body or headers were altered in transit.';
    } else {
      dkimStatus = 'present';
      dkimDetail = `DKIM signature found for domain "${dkimDomain}" (selector: ${dkimSelector || 'default'}).`;
    }
  }

  // DKIM Alignment: Does d= match From domain?
  const dkimAligned = Boolean(fromDomain && dkimDomain && (fromDomain === dkimDomain || dkimDomain.endsWith('.' + fromDomain)));

  // 3. DMARC Analysis
  let dmarcStatus = 'none';
  let dmarcPolicy = 'none';
  let dmarcDetail = 'Domain has not published a DMARC policy record.';

  if (combinedAuth.includes('dmarc=pass')) {
    dmarcStatus = 'pass';
    dmarcDetail = 'DMARC alignment verified. SPF or DKIM aligned with From domain.';
  } else if (combinedAuth.includes('dmarc=fail')) {
    dmarcStatus = 'fail';
    dmarcDetail = 'DMARC verification FAILED! Neither SPF nor DKIM aligns with header From address.';
  }

  // Check policy if mentioned
  if (combinedAuth.includes('action=reject') || combinedAuth.includes('p=reject')) {
    dmarcPolicy = 'reject';
  } else if (combinedAuth.includes('action=quarantine') || combinedAuth.includes('p=quarantine')) {
    dmarcPolicy = 'quarantine';
  } else if (combinedAuth.includes('action=none') || combinedAuth.includes('p=none')) {
    dmarcPolicy = 'none';
  }

  // Synthetic DMARC evaluation if header not explicit
  if (dmarcStatus === 'none' && fromDomain) {
    if ((spfStatus === 'pass' && spfAligned) || (dkimStatus === 'pass' && dkimAligned)) {
      dmarcStatus = 'pass';
      dmarcDetail = 'Synthetically verified: SPF/DKIM passes and aligns with RFC 5322 From.';
    } else if (spfStatus === 'fail' || (spfStatus !== 'pass' && dkimStatus !== 'pass')) {
      dmarcStatus = 'fail';
      dmarcDetail = 'Synthetically evaluated: Both SPF and DKIM fail alignment with RFC 5322 From.';
    }
  }

  // Overall Auth Score (0 to 100, where 100 is pristine authentic)
  let authTrustScore = 100;
  if (spfStatus === 'fail') authTrustScore -= 40;
  if (spfStatus === 'softfail') authTrustScore -= 20;
  if (spfStatus === 'none') authTrustScore -= 15;
  if (!spfAligned && spfStatus !== 'none') authTrustScore -= 15;

  if (dkimStatus === 'fail') authTrustScore -= 35;
  if (dkimStatus === 'none') authTrustScore -= 15;
  if (!dkimAligned && dkimDomain) authTrustScore -= 20;

  if (dmarcStatus === 'fail') authTrustScore -= 30;

  authTrustScore = Math.max(0, Math.min(100, authTrustScore));

  return {
    spf: {
      status: spfStatus,
      detail: spfDetail,
      aligned: spfAligned,
      senderIp: spfSenderIp,
      authorizedDomain: spfAuthorizedDomain || returnPathDomain
    },
    dkim: {
      status: dkimStatus,
      detail: dkimDetail,
      aligned: dkimAligned,
      signingDomain: dkimDomain,
      selector: dkimSelector
    },
    dmarc: {
      status: dmarcStatus,
      policy: dmarcPolicy,
      detail: dmarcDetail
    },
    domainAlignment: {
      fromDomain,
      returnPathDomain,
      dkimDomain,
      isFullyAligned: spfAligned && dkimAligned
    },
    authTrustScore
  };
}
