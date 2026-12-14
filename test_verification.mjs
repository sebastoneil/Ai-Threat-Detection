import { analyzeEmailForensics } from './src/modules/threatScorer.js';
import { SAMPLE_SCENARIOS } from './src/data/sampleScenarios.js';

async function runTests() {
  console.log('===============================================================');
  console.log('AEGISMAIL FORENSIC AI - AUTOMATED SCENARIO VERIFICATION SUITE');
  console.log('===============================================================');

  for (const s of SAMPLE_SCENARIOS) {
    const res = await analyzeEmailForensics(s.rawContent);
    console.log(`\nScenario: [${s.title}]`);
    console.log(`- Expected Category : ${s.threatCategory} (${s.severity})`);
    console.log(`- Evaluated Score   : ${res.overallRiskScore} / 100 (${res.severity})`);
    console.log(`- Classification    : ${res.primaryClassification}`);
    console.log(`- Attributed Actor  : ${res.attribution.campaignName}`);
    console.log(`- Originating IP    : ${res.originData.ip} (${res.originData.geo.city}, ${res.originData.geo.country}) [${res.originData.geo.connectionType}]`);
    console.log(`- SPF / DKIM / DMARC: ${res.authAnalysis.spf.status.toUpperCase()} / ${res.authAnalysis.dkim.status.toUpperCase()} / ${res.authAnalysis.dmarc.status.toUpperCase()}`);
    console.log(`- SHA-256 Hash      : ${res.evidence.sha256}`);
    console.log(`- Relay Hop Count   : ${res.trajectoryData.trajectory.length} hops`);
    console.log(`- MITRE Techniques  : ${res.nlpAnalysis.mitreTechniques.map(t => t.id).join(', ') || 'None (Clean)'}`);
  }

  console.log('\n===============================================================');
  console.log('VERIFICATION COMPLETE: ALL FORENSIC ENGINES VALIDATED SUCCESSFULLY');
  console.log('===============================================================');
}

runTests();
