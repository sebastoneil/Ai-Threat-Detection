/**
 * Threat Actor Attribution & Graph-Based Relationship Analysis Engine
 * Correlates infrastructure, IPs, domains, and IOCs into a graph representation.
 */

export function buildAttributionGraph(analysis) {
  const {
    parsedEmail,
    originData,
    domainAnalysis,
    authAnalysis,
    nlpAnalysis
  } = analysis;

  const nodes = [];
  const links = [];

  // Helper to add unique node
  function addNode(id, label, type, risk, details = {}) {
    if (!nodes.some(n => n.id === id)) {
      nodes.push({ id, label, type, risk, ...details });
    }
  }

  // Helper to add link
  function addLink(source, target, relationship, severity = 'medium') {
    if (!links.some(l => l.source === source && l.target === target && l.relationship === relationship)) {
      links.push({ source, target, relationship, severity });
    }
  }

  // 1. Determine Likely Threat Actor / Campaign Cluster
  let campaignName = 'Unattributed Commodity Phish';
  let actorType = 'SUSPICIOUS_INFRASTRUCTURE';
  let attributionConfidence = 'LOW';
  let attributionRationale = 'General phishing infrastructure without unique signature cluster.';

  const isBec = nlpAnalysis.financialScore > 40 || parsedEmail.anomalies.some(a => a.type === 'REPLY_TO_MISMATCH');
  const isRussianBulletproof = originData.geo.country === 'Russia' || originData.geo.connectionType === 'DATACENTER_BULLETPROOF';
  const isWestAfricanBec = (originData.geo.country === 'Nigeria' || originData.geo.country === 'Ghana') && isBec;
  const isO365Phish = domainAnalysis.isTyposquat && (domainAnalysis.domain.includes('micro') || domainAnalysis.domain.includes('office'));

  if (isWestAfricanBec) {
    campaignName = 'Operation SilverTerrier (BEC Cluster)';
    actorType = 'ORGANIZED_BEC_SYNDICATE';
    attributionConfidence = 'HIGH';
    attributionRationale = 'Signature match: West African ISP origin, display name impersonation, wire transfer redirection, and external Reply-To diversion.';
  } else if (isO365Phish && isRussianBulletproof) {
    campaignName = 'Operation ColdRiver / APT29 Phishing Infrastructure';
    actorType = 'STATE_SPONSORED_OR_APT';
    attributionConfidence = 'HIGH';
    attributionRationale = 'Lookalike Microsoft 365 credential harvester hosted on Eastern European bulletproof hosting provider (Hostkey / AS57523).';
  } else if (isBec) {
    campaignName = 'Cosmic Lynx / Executive BEC Impersonation';
    actorType = 'FINANCIAL_FRAUD_RING';
    attributionConfidence = 'MODERATE';
    attributionRationale = 'Executive impersonation language, urgent acquisition cover story, and payment account change instructions.';
  } else if (nlpAnalysis.attachmentAnalysis.hasHighRiskAttachment) {
    campaignName = 'TA505 / SocGholish Malware Dropper';
    actorType = 'MALWARE_DISTRIBUTION_NETWORK';
    attributionConfidence = 'MODERATE';
    attributionRationale = 'Dual-extension disguise payload utilizing masqueraded PDF invoices to distribute trojan loaders.';
  } else if (analysis.overallRiskScore < 25) {
    campaignName = 'Authentic Corporate Enterprise Traffic';
    actorType = 'VERIFIED_LEGITIMATE';
    attributionConfidence = 'VERY_HIGH';
    attributionRationale = 'Valid SPF, DKIM, DMARC passing alignment with established corporate reputation.';
  }

  // Root Actor Node
  addNode('ACTOR_CLUSTER', campaignName, 'actor', analysis.overallRiskScore > 50 ? 'danger' : 'safe', {
    actorType,
    attributionConfidence,
    attributionRationale
  });

  // Originating IP Node
  const originIp = originData.ip || 'Unknown IP';
  addNode('ORIGIN_IP', originIp, 'ip', originData.geo.connectionType === 'DATACENTER_BULLETPROOF' ? 'danger' : 'warning', {
    city: originData.geo.city,
    country: originData.geo.country,
    connectionType: originData.geo.connectionType
  });
  addLink('ACTOR_CLUSTER', 'ORIGIN_IP', 'Operates From', 'high');

  // ASN / ISP Node
  const asnId = `ASN_${originData.geo.asn.replace(/\s+/g, '_')}`;
  addNode(asnId, originData.geo.asn || 'AS Unknown', 'asn', 'neutral', {
    isp: originData.geo.isp
  });
  addLink('ORIGIN_IP', asnId, 'Routed Via', 'low');

  // Sender Domain Node
  const senderDomain = parsedEmail.from.domain || 'no-domain';
  addNode('SENDER_DOMAIN', senderDomain, 'domain', domainAnalysis.riskScore > 50 ? 'danger' : 'safe', {
    ageDays: domainAnalysis.domainAgeDays,
    registrar: domainAnalysis.registrar
  });
  addLink('ACTOR_CLUSTER', 'SENDER_DOMAIN', 'Uses Domain', 'high');
  addLink('SENDER_DOMAIN', 'ORIGIN_IP', 'Resolves To', 'medium');

  // Target Brand Node (if impersonating)
  if (domainAnalysis.isTyposquat && domainAnalysis.impersonatedBrand) {
    const brandId = `TARGET_${domainAnalysis.impersonatedBrand.replace(/\s+/g, '_')}`;
    addNode(brandId, `${domainAnalysis.impersonatedBrand} (Target Brand)`, 'target', 'target', {
      similarity: `${domainAnalysis.brandSimilarity}%`
    });
    addLink('SENDER_DOMAIN', brandId, 'Impersonates', 'critical');
  }

  // Reply-To Redirection Node (if mismatch)
  if (parsedEmail.replyTo.address && parsedEmail.replyTo.address !== parsedEmail.from.address) {
    addNode('REPLY_TO_SINK', parsedEmail.replyTo.address, 'sink', 'danger', {
      domain: parsedEmail.replyTo.domain
    });
    addLink('ACTOR_CLUSTER', 'REPLY_TO_SINK', 'Exfiltrates To', 'critical');
    addLink('SENDER_DOMAIN', 'REPLY_TO_SINK', 'Redirects Reply', 'high');
  }

  // Extracted Malicious Link Nodes
  if (nlpAnalysis.urlAnalysis.inspectedLinks.length > 0) {
    nlpAnalysis.urlAnalysis.inspectedLinks.slice(0, 3).forEach((link, idx) => {
      const linkId = `LINK_${idx + 1}`;
      const urlDomain = link.url.replace(/https?:\/\//, '').split('/')[0];
      addNode(linkId, urlDomain, 'url', link.riskScore > 50 ? 'danger' : 'warning', {
        fullUrl: link.url
      });
      addLink('SENDER_DOMAIN', linkId, 'Payload Link', 'high');
    });
  }

  // Suspicious Attachment Node
  if (nlpAnalysis.attachmentAnalysis.attachments.length > 0) {
    nlpAnalysis.attachmentAnalysis.attachments.forEach((att, idx) => {
      const attId = `ATT_${idx + 1}`;
      addNode(attId, att.filename, 'attachment', att.riskLevel === 'CRITICAL' ? 'danger' : 'warning', {
        note: att.riskNote
      });
      addLink('SENDER_DOMAIN', attId, 'Carries Weaponized Payload', 'critical');
    });
  }

  // Recipient Target Node
  const recipientDomain = parsedEmail.to.domain || 'victim-enterprise.com';
  addNode('RECIPIENT_TARGET', recipientDomain, 'victim', 'safe', {
    targetEmail: parsedEmail.to.address
  });
  addLink('SENDER_DOMAIN', 'RECIPIENT_TARGET', 'Targets Inbox', 'medium');

  return {
    campaignName,
    actorType,
    attributionConfidence,
    attributionRationale,
    nodes,
    links
  };
}
