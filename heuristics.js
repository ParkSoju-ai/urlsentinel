/**
 * heuristics.js
 * ---------------------------------------------------------------------------
 * The detection rule library. Every rule is a small, single-purpose function
 * that receives a parsed URL context object and returns zero or more
 * "finding" objects. analyzer.js orchestrates these rules and aggregates
 * their output into a risk score.
 *
 * Finding shape:
 * {
 *   id: 'unique-rule-id',
 *   severity: 'info' | 'low' | 'medium' | 'high' | 'critical',
 *   category: 'URL Structure' | 'Domain' | 'Protocol' | 'Credentials' |
 *             'Tracking' | 'Encoding' | 'File Download' | 'Phishing Wording',
 *   title: 'Short human-readable title',
 *   explanation: 'Why this matters, in plain language.',
 *   recommendation: 'What the user should do about it.',
 *   weight: number  // points subtracted from the 100-point security score
 * }
 * ---------------------------------------------------------------------------
 */

const LSHeuristics = (() => {

  const DANGEROUS_EXTENSIONS = [
    'exe', 'scr', 'bat', 'cmd', 'ps1', 'js', 'jar', 'apk', 'iso', 'dmg', 'zip', 'rar'
  ];

  const TRACKING_PARAMS = [
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
    'fbclid', 'gclid', 'mc_eid', 'ref', 'source', 'campaign', 'igshid', 'yclid'
  ];

  const PHISHING_WORDS = [
    'login', 'verify', 'confirm', 'secure', 'password', 'wallet', 'bank',
    'invoice', 'payment', 'reset', 'airdrop', 'claim', 'gift', 'bonus',
    'suspended', 'unlock', 'urgent', 'update-account'
  ];

  const SUSPICIOUS_TLDS = [
    'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'work', 'click',
    'link', 'gdn', 'cam', 'country', 'kim', 'science', 'party'
  ];

  // A small curated set of commonly-impersonated brand domains for the
  // look-alike / homograph check. This is intentionally short — it is a
  // heuristic aid, not an authoritative brand database.
  const COMMONLY_IMPERSONATED = [
    'google.com', 'paypal.com', 'apple.com', 'microsoft.com', 'amazon.com',
    'facebook.com', 'instagram.com', 'netflix.com', 'bankofamerica.com',
    'wellsfargo.com', 'chase.com', 'coinbase.com', 'binance.com', 'github.com',
    'linkedin.com', 'dropbox.com', 'outlook.com', 'yahoo.com', 'x.com', 'twitter.com'
  ];

  function finding(id, severity, category, title, explanation, recommendation, weight) {
    return { id, severity, category, title, explanation, recommendation, weight };
  }

  // ---------------------------------------------------------------------
  // URL structure
  // ---------------------------------------------------------------------
  function checkURLStructure(ctx) {
    const out = [];
    const { raw, urlObj } = ctx;

    if (!urlObj) {
      out.push(finding(
        'invalid-url', 'high', 'URL Structure', 'URL could not be parsed',
        'This text does not form a syntactically valid URL, or is missing a recognized scheme (e.g. https://).',
        'Double-check the link was copied in full. Do not open it in a browser as-is.',
        25
      ));
      return out;
    }

    if (raw.length > 200) {
      out.push(finding(
        'long-url', 'medium', 'URL Structure', 'Unusually long URL',
        `This URL is ${raw.length} characters long. Attackers sometimes use very long URLs to bury the real destination or hide payloads deep in the query string, out of casual view.`,
        'Inspect the full URL carefully, or use the "Decode URL" tool to reveal its structure before visiting.',
        8
      ));
    }

    const params = urlObj.searchParams;
    const paramCount = Array.from(params.keys()).length;
    if (paramCount > 12) {
      out.push(finding(
        'excessive-params', 'low', 'URL Structure', 'Excessive number of parameters',
        `This URL carries ${paramCount} query parameters. A very high parameter count can indicate tracking chains, redirect payloads, or obfuscated data.`,
        'Consider using the "Remove Tracking Parameters" tool to simplify the link.',
        4
      ));
    }

    const keys = Array.from(params.keys());
    const dupSet = new Set();
    const seen = new Set();
    keys.forEach(k => {
      if (seen.has(k)) dupSet.add(k);
      seen.add(k);
    });
    if (dupSet.size > 0) {
      out.push(finding(
        'duplicate-params', 'low', 'URL Structure', 'Duplicate query parameters',
        `The parameter${dupSet.size > 1 ? 's' : ''} "${Array.from(dupSet).join(', ')}" appear more than once. Duplicate parameters are sometimes used to confuse URL parsers into behaving differently than the visible link suggests (parameter pollution).`,
        'Treat this link with caution and verify the destination through another channel.',
        6
      ));
    }

    // Nested URL: a query param value that is itself a full URL
    for (const [key, value] of params.entries()) {
      if (/^(https?:\/\/|%68%74%74%70|www\.)/i.test(value) || /^https?%3a%2f%2f/i.test(value)) {
        out.push(finding(
          'nested-url', 'high', 'URL Structure', 'URL nested inside a parameter',
          `The parameter "${key}" contains what looks like another full URL. This pattern is common in open-redirect abuse, where a trusted-looking domain silently forwards the visitor to an attacker-controlled site.`,
          'Do not assume the visible domain is the final destination. Decode and inspect the nested URL before proceeding.',
          15
        ));
        break;
      }
    }

    // Suspicious fragment (things after #) that look like encoded payloads
    if (urlObj.hash && urlObj.hash.length > 40) {
      out.push(finding(
        'suspicious-fragment', 'low', 'URL Structure', 'Large URL fragment',
        'The fragment portion of this URL (after "#") is unusually large. Fragments are never sent to the server, so legitimate sites rarely need long ones — this can indicate client-side redirect logic or data smuggling.',
        'Inspect the fragment content with the "Decode URL" tool.',
        4
      ));
    }

    return out;
  }

  // ---------------------------------------------------------------------
  // Protocol
  // ---------------------------------------------------------------------
  function checkProtocol(ctx) {
    const out = [];
    const { urlObj } = ctx;
    if (!urlObj) return out;
    const proto = urlObj.protocol.replace(':', '');

    switch (proto) {
      case 'https':
        break; // no finding — expected/safe
      case 'http':
        out.push(finding(
          'plain-http', 'medium', 'Protocol', 'Unencrypted HTTP connection',
          'This link uses HTTP instead of HTTPS. Traffic sent over plain HTTP can be intercepted or modified in transit by anyone on the network path.',
          'Prefer sites that support HTTPS. If you must proceed, avoid entering passwords or payment details.',
          10
        ));
        break;
      case 'javascript':
        out.push(finding(
          'javascript-protocol', 'critical', 'Protocol', 'javascript: URI',
          'This is a "javascript:" URI, which executes arbitrary script the moment it is activated, rather than navigating to a page. This is a classic technique for self-XSS and clipboard-hijack scams ("paste this into your address bar").',
          'Never paste or click javascript: links from an untrusted source, especially if you were told to paste it yourself.',
          40
        ));
        break;
      case 'data':
        out.push(finding(
          'data-protocol', 'high', 'Protocol', 'data: URI',
          'This is a "data:" URI, which embeds an entire file (HTML, script, or binary) directly inside the link itself instead of pointing to a remote page. This can be used to smuggle phishing pages or scripts past link scanners that only check domains.',
          'Treat embedded data URIs as untrusted executable content. Do not open unless you generated it yourself.',
          25
        ));
        break;
      case 'blob':
        out.push(finding(
          'blob-protocol', 'medium', 'Protocol', 'blob: URI',
          'This is a "blob:" URI, referencing in-memory data from a specific browser session. These are not portable and are unusual to receive from someone else.',
          'blob: links generally only work in the browser tab that created them — treat one shared to you as suspicious.',
          10
        ));
        break;
      case 'file':
        out.push(finding(
          'file-protocol', 'high', 'Protocol', 'file: URI',
          'This link points to a local file path rather than a website. Opening it could load a file already present on your (or a shared) filesystem, potentially exposing local content.',
          'Do not open file: links from untrusted sources.',
          20
        ));
        break;
      case 'ftp':
        out.push(finding(
          'ftp-protocol', 'low', 'Protocol', 'FTP link',
          'This link uses the FTP protocol, which is largely unencrypted and considered legacy for general browsing.',
          'Confirm the source is trustworthy before transferring files over FTP.',
          5
        ));
        break;
      case 'mailto':
        out.push(finding(
          'mailto-protocol', 'info', 'Protocol', 'mailto: link',
          'This link opens a pre-filled email draft rather than a web page. Check the pre-filled recipient and subject for anything unexpected.',
          'Review the draft before sending, particularly the "To" address.',
          2
        ));
        break;
      default:
        out.push(finding(
          'unknown-protocol', 'medium', 'Protocol', `Unrecognized protocol "${proto}:"`,
          'This URL scheme is not one commonly encountered in everyday browsing, which makes its behavior harder to predict.',
          'Research the protocol handler before opening this link.',
          10
        ));
    }
    return out;
  }

  // ---------------------------------------------------------------------
  // Domain analysis
  // ---------------------------------------------------------------------
  function checkDomain(ctx) {
    const out = [];
    const { urlObj } = ctx;
    if (!urlObj) return out;
    const hostRaw = urlObj.hostname;
    const host = hostRaw.toLowerCase();

    if (host === 'localhost' || host === '0.0.0.0') {
      out.push(finding(
        'localhost-host', 'medium', 'Domain', 'Points to localhost',
        'This URL resolves to your own machine ("localhost"), not a remote website. Links pointing at localhost are sometimes used to probe locally running services (a technique called SSRF/local port scanning) when embedded in another context.',
        'Only open localhost links you created yourself.',
        10
      ));
    } else if (LSUtils.isIPv4(host)) {
      out.push(finding(
        'ipv4-host', 'medium', 'Domain', 'Raw IPv4 address as host',
        'This link uses a numeric IP address instead of a domain name. Legitimate consumer-facing sites almost always use a named domain; raw IPs are common in malware command-and-control links and unregistered phishing infrastructure.',
        'Be cautious. Verify the destination independently before entering any credentials.',
        15
      ));
      if (LSUtils.isPrivateIPv4(host)) {
        out.push(finding(
          'private-ipv4', 'medium', 'Domain', 'Private/reserved IP range',
          'This IP address falls within a private or reserved range (e.g. 10.x, 172.16-31.x, 192.168.x, or loopback). Such addresses only make sense on a local network and should not appear in links meant for the public internet.',
          'This is likely either a testing artifact or an attempt to reach an internal network resource.',
          10
        ));
      }
    } else if (LSUtils.isIPv6(hostRaw)) {
      out.push(finding(
        'ipv6-host', 'medium', 'Domain', 'Raw IPv6 address as host',
        'This link uses a literal IPv6 address instead of a domain name, which is unusual for mainstream websites and more common in infrastructure or command-and-control links.',
        'Verify the destination independently before proceeding.',
        15
      ));
    }

    // Punycode / IDN
    if (host.includes('xn--')) {
      out.push(finding(
        'punycode-domain', 'high', 'Domain', 'Punycode (internationalized) domain',
        'This domain uses Punycode encoding (xn--), meaning it contains non-Latin characters. This is frequently abused for homograph attacks, where letters that look identical to Latin characters (e.g. Cyrillic "а" vs Latin "a") are used to imitate a trusted brand.',
        'Carefully compare this domain, character by character, against the legitimate site before trusting it.',
        20
      ));
    } else if (/[^\x00-\x7F]/.test(hostRaw)) {
      out.push(finding(
        'unicode-domain', 'medium', 'Domain', 'Unicode characters in domain',
        'This domain contains non-ASCII characters. While internationalized domains are legitimate in many languages, mixing scripts is also a common homograph-attack technique.',
        'Confirm this is the domain you expect, ideally by typing it manually rather than clicking.',
        12
      ));
    }

    // Mixed-alphabet detection (e.g. Latin + Cyrillic in the same label)
    const scriptFlags = {
      latin: /[a-zA-Z]/.test(hostRaw),
      cyrillic: /[\u0400-\u04FF]/.test(hostRaw),
      greek: /[\u0370-\u03FF]/.test(hostRaw)
    };
    const scriptCount = Object.values(scriptFlags).filter(Boolean).length;
    if (scriptCount > 1) {
      out.push(finding(
        'mixed-alphabets', 'critical', 'Domain', 'Mixed character alphabets in domain',
        'This domain mixes characters from more than one writing system in a way that is very rarely legitimate. This is a strong signal of a homograph/look-alike attack designed to visually impersonate a trusted brand.',
        'Treat this domain as untrustworthy. Do not enter any credentials.',
        30
      ));
    }

    // Subdomain count
    const labels = host.split('.');
    const subdomainCount = Math.max(labels.length - 2, 0);
    if (subdomainCount >= 4) {
      out.push(finding(
        'many-subdomains', 'medium', 'Domain', 'Excessive number of subdomains',
        `This host has ${subdomainCount} subdomain levels. Long subdomain chains are a common trick to push a familiar-looking brand name (e.g. "paypal.com.secure-login.example.net") earlier in the string, where it visually resembles the real domain while the actual registered domain is at the end.`,
        `The domain that actually matters is the last two labels: "${labels.slice(-2).join('.')}". Verify that is what you expect.`,
        12
      ));
    }

    // TLD check
    const tld = labels[labels.length - 1];
    if (SUSPICIOUS_TLDS.includes(tld)) {
      out.push(finding(
        'suspicious-tld', 'low', 'Domain', `Free or high-abuse TLD (.${tld})`,
        `The ".${tld}" top-level domain is frequently used for free or very low-cost registrations, which correlates with higher rates of abuse in threat intelligence datasets. This alone is not proof of malice.`,
        'Weigh this alongside other findings rather than in isolation.',
        6
      ));
    }

    // Look-alike / homograph vs commonly impersonated brands
    const registrable = labels.slice(-2).join('.');
    for (const brand of COMMONLY_IMPERSONATED) {
      if (registrable === brand) continue;
      const sim = LSUtils.similarityScore(registrable, brand);
      if (sim >= 75 && sim < 100) {
        out.push(finding(
          'lookalike-domain', 'critical', 'Domain', `Looks similar to "${brand}"`,
          `The domain "${registrable}" is ${sim}% textually similar to the well-known domain "${brand}" but is not the same domain. This is a hallmark of typosquatting or look-alike phishing, where attackers register domains one character off from a trusted brand.`,
          `Do not treat this as "${brand}". Navigate to the real site by typing the address yourself or using a saved bookmark.`,
          25
        ));
        break;
      }
    }

    return out;
  }

  // ---------------------------------------------------------------------
  // Credentials in URL
  // ---------------------------------------------------------------------
  function checkCredentials(ctx) {
    const out = [];
    const { urlObj } = ctx;
    if (!urlObj) return out;
    if (urlObj.username || urlObj.password) {
      out.push(finding(
        'embedded-credentials', 'critical', 'Credentials', 'Embedded username/password in URL',
        'This URL embeds a username and/or password directly (the user:pass@host format). Modern websites almost never use this format for legitimate navigation. Attackers sometimes abuse it to disguise the real destination — everything before the "@" is just credentials, and the actual host follows it.',
        `The real destination is "${urlObj.hostname}". Do not assume the text before "@" is the domain.`,
        30
      ));
    }
    return out;
  }

  // ---------------------------------------------------------------------
  // Tracking parameters
  // ---------------------------------------------------------------------
  function checkTracking(ctx) {
    const out = [];
    const { urlObj } = ctx;
    if (!urlObj) return out;
    const present = TRACKING_PARAMS.filter(p => urlObj.searchParams.has(p));
    if (present.length > 0) {
      out.push(finding(
        'tracking-params', 'info', 'Tracking', 'Tracking parameters present',
        `This URL includes ${present.length} known tracking parameter${present.length > 1 ? 's' : ''} (${present.join(', ')}), used by marketing and analytics platforms to identify you across clicks and sessions. This is common on legitimate links, not necessarily malicious.`,
        'Use the "Remove Tracking Parameters" tool to get a cleaner link before sharing it.',
        1
      ));
    }
    return out;
  }

  // ---------------------------------------------------------------------
  // Encoded content
  // ---------------------------------------------------------------------
  function checkEncoding(ctx) {
    const out = [];
    const { raw, urlObj } = ctx;

    const { depth } = LSUtils.encodingDepth(raw);
    if (depth >= 2) {
      out.push(finding(
        'double-encoding', 'high', 'Encoding', 'Multiple layers of percent-encoding',
        `This URL appears to be percent-encoded ${depth} times in sequence. Multi-layer encoding is a common evasion technique used to slip malicious payloads past simple filters that only decode once.`,
        'Use "Decode URL" to see the fully decoded destination before visiting.',
        18
      ));
    } else if (/%[0-9a-fA-F]{2}/.test(raw)) {
      out.push(finding(
        'percent-encoding', 'info', 'Encoding', 'Percent-encoded characters present',
        'This URL contains percent-encoded characters. This is normal for URLs with spaces or special characters, but it can also be used to obscure content from a quick visual read.',
        'Decode the URL to confirm the encoded characters are benign.',
        2
      ));
    }

    if (LSUtils.hasUnicodeEscapes(raw)) {
      out.push(finding(
        'unicode-escapes', 'medium', 'Encoding', 'Unicode escape sequences present',
        'This URL contains \\uXXXX-style unicode escape sequences, which is unusual outside of source code or JSON payloads and can indicate an attempt to smuggle a script string.',
        'Inspect the decoded content carefully before use.',
        10
      ));
    }

    if (urlObj) {
      for (const [key, value] of urlObj.searchParams.entries()) {
        if (LSUtils.looksLikeBase64(value)) {
          const decoded = LSUtils.tryBase64Decode(value);
          out.push(finding(
            `base64-param-${key}`, 'low', 'Encoding', `Base64-like value in "${key}"`,
            decoded
              ? `The parameter "${key}" decodes from Base64 to readable text. Base64 is often used legitimately to pass structured data, but it also hides content from a casual glance.`
              : `The parameter "${key}" has the shape of Base64-encoded data, though it did not decode to clean text.`,
            'Use "Decode URL" to inspect the decoded value before trusting this link.',
            5
          ));
        }
      }
      const path = urlObj.pathname.split('/').filter(Boolean);
      path.forEach(segment => {
        if (LSUtils.looksLikeHex(segment)) {
          out.push(finding(
            `hex-path-${segment.slice(0, 6)}`, 'info', 'Encoding', 'Hex-like path segment',
            'A segment of the URL path consists entirely of hexadecimal characters, which can be an encoded identifier or, less commonly, obfuscated content.',
            'Not inherently dangerous — flagged for awareness.',
            2
          ));
        }
      });
    }

    return out;
  }

  // ---------------------------------------------------------------------
  // Dangerous file downloads
  // ---------------------------------------------------------------------
  function checkFileDownload(ctx) {
    const out = [];
    const { urlObj } = ctx;
    if (!urlObj) return out;
    const path = urlObj.pathname.toLowerCase();
    const match = path.match(/\.([a-z0-9]+)$/);
    if (match && DANGEROUS_EXTENSIONS.includes(match[1])) {
      const ext = match[1];
      const executable = ['exe', 'scr', 'bat', 'cmd', 'ps1', 'js', 'jar', 'apk'].includes(ext);
      out.push(finding(
        `dangerous-file-${ext}`, executable ? 'high' : 'medium', 'File Download',
        `Link points directly to a .${ext} file`,
        executable
          ? `This link downloads a ".${ext}" file, a format that can execute code on your device the moment it is run. This is one of the most common payloads in malware distribution links.`
          : `This link downloads a ".${ext}" archive or disk image, which can contain executable content once opened or mounted.`,
        'Only download files of this type from sources you fully trust, and scan them with local antivirus before opening.',
        executable ? 22 : 12
      ));
    }
    return out;
  }

  // ---------------------------------------------------------------------
  // Phishing wording
  // ---------------------------------------------------------------------
  function checkPhishingWords(ctx) {
    const out = [];
    const { raw } = ctx;
    const lower = raw.toLowerCase();
    const hits = PHISHING_WORDS.filter(w => lower.includes(w));
    if (hits.length > 0) {
      out.push(finding(
        'phishing-wording', 'low', 'Phishing Wording', 'Contains urgency/credential-themed wording',
        `The URL text includes word${hits.length > 1 ? 's' : ''} commonly seen in phishing campaigns (${hits.slice(0, 6).join(', ')}${hits.length > 6 ? '…' : ''}). These words are frequently used to create urgency around logins, payments, or account security. This alone does not mean the link is malicious — legitimate sites use this language too.`,
        'Treat this as one signal among many, not a verdict. Combine with domain and protocol findings.',
        3 * Math.min(hits.length, 4)
      ));
    }
    return out;
  }

  // Full rule set, run in order by analyzer.js
  const RULES = [
    checkURLStructure,
    checkProtocol,
    checkDomain,
    checkCredentials,
    checkTracking,
    checkEncoding,
    checkFileDownload,
    checkPhishingWords
  ];

  return {
    RULES,
    DANGEROUS_EXTENSIONS,
    TRACKING_PARAMS,
    PHISHING_WORDS,
    SUSPICIOUS_TLDS,
    COMMONLY_IMPERSONATED
  };
})();
