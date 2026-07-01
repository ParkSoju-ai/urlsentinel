/**
 * analyzer.js
 * ---------------------------------------------------------------------------
 * Orchestrates the heuristic rules in heuristics.js against a single URL,
 * builds the statistics panel data, and computes the final 0-100 security
 * score. This is the main entry point used by app.js.
 * ---------------------------------------------------------------------------
 */

const LSAnalyzer = (() => {

  function parseURL(raw) {
    let candidate = raw.trim();
    if (!candidate) return null;

    // Allow bare "www." or bare domains typed without a scheme.
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
      candidate = 'http://' + candidate;
    }

    try {
      return new URL(candidate);
    } catch (e) {
      return null;
    }
  }

  function buildStats(raw, urlObj) {
    const stats = {
      protocol: urlObj ? urlObj.protocol.replace(':', '') : 'n/a',
      domain: urlObj ? urlObj.hostname : 'n/a',
      tld: urlObj ? urlObj.hostname.split('.').slice(-1)[0] : 'n/a',
      urlLength: raw.length,
      paramCount: urlObj ? Array.from(urlObj.searchParams.keys()).length : 0,
      subdomainCount: urlObj ? Math.max(urlObj.hostname.split('.').length - 2, 0) : 0,
      encodedChars: (raw.match(/%[0-9a-fA-F]{2}/g) || []).length,
      trackingParams: urlObj
        ? LSHeuristics.TRACKING_PARAMS.filter(p => urlObj.searchParams.has(p)).length
        : 0,
      entropy: LSUtils.shannonEntropy(raw)
    };
    return stats;
  }

  function severityWeight(sev) {
    return { info: 0, low: 1, medium: 2, high: 3, critical: 4 }[sev] || 0;
  }

  function computeScore(findings) {
    let score = 100;
    findings.forEach(f => { score -= f.weight; });
    score = Math.max(0, Math.min(100, Math.round(score)));

    // A single critical finding is, by definition, a strong enough signal
    // that the overall link cannot be scored above the "High Risk" band —
    // even if it is the only issue found.
    if (findings.some(f => f.severity === 'critical')) {
      score = Math.min(score, 39);
    }

    let band;
    if (score >= 90) band = { label: 'Safe', tier: 'safe' };
    else if (score >= 70) band = { label: 'Review', tier: 'review' };
    else if (score >= 40) band = { label: 'Suspicious', tier: 'suspicious' };
    else band = { label: 'High Risk', tier: 'high-risk' };

    return { score, ...band };
  }

  /**
   * Run the full analysis pipeline on a raw URL string.
   * Returns a report object consumed by app.js / report.js.
   */
  function analyze(raw) {
    const trimmed = (raw || '').trim();
    const urlObj = parseURL(trimmed);
    const ctx = { raw: trimmed, urlObj };

    let findings = [];
    LSHeuristics.RULES.forEach(rule => {
      try {
        findings = findings.concat(rule(ctx) || []);
      } catch (e) {
        // A single rule failure should never break the whole analysis.
        console.error('Heuristic rule failed:', rule.name, e);
      }
    });

    // Sort findings by severity (most severe first) for display.
    findings.sort((a, b) => severityWeight(b.severity) - severityWeight(a.severity));

    const stats = buildStats(trimmed, urlObj);
    const scoreInfo = computeScore(findings);

    return {
      input: trimmed,
      valid: !!urlObj,
      urlObj,
      findings,
      stats,
      score: scoreInfo.score,
      riskLabel: scoreInfo.label,
      riskTier: scoreInfo.tier,
      timestamp: LSUtils.nowISO()
    };
  }

  /** Remove all known tracking parameters, returning a clean URL string. */
  function removeTracking(urlObj) {
    if (!urlObj) return '';
    const clone = new URL(urlObj.toString());
    LSHeuristics.TRACKING_PARAMS.forEach(p => clone.searchParams.delete(p));
    return clone.toString();
  }

  /** Normalize a URL: lowercase host, strip default ports, collapse slashes. */
  function normalize(urlObj) {
    if (!urlObj) return '';
    const clone = new URL(urlObj.toString());
    clone.hostname = clone.hostname.toLowerCase();
    if ((clone.protocol === 'http:' && clone.port === '80') ||
        (clone.protocol === 'https:' && clone.port === '443')) {
      clone.port = '';
    }
    clone.pathname = clone.pathname.replace(/\/{2,}/g, '/');
    if (clone.pathname.length > 1 && clone.pathname.endsWith('/')) {
      clone.pathname = clone.pathname.slice(0, -1);
    }
    return clone.toString();
  }

  /** Fully decode a URL (iteratively) for the "Decode URL" tool. */
  function decode(raw) {
    const { depth, finalDecoded } = LSUtils.encodingDepth(raw);
    return { depth, decoded: finalDecoded };
  }

  /** Compare two URLs for the Compare Mode feature. */
  function compare(rawA, rawB) {
    const a = parseURL(rawA);
    const b = parseURL(rawB);
    const hostA = a ? a.hostname : rawA;
    const hostB = b ? b.hostname : rawB;
    const similarity = LSUtils.similarityScore(hostA, hostB);

    const diffs = [];
    const maxLen = Math.max(hostA.length, hostB.length);
    for (let i = 0; i < maxLen; i++) {
      if (hostA[i] !== hostB[i]) {
        diffs.push({ index: i, a: hostA[i] || '', b: hostB[i] || '' });
      }
    }

    return {
      hostA, hostB, similarity, diffs,
      identical: hostA === hostB
    };
  }

  return { analyze, removeTracking, normalize, decode, compare, parseURL };
})();
