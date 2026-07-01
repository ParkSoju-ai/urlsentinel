/**
 * utils.js
 * ---------------------------------------------------------------------------
 * Generic, dependency-free helper functions used across LinkSentinel.
 * Nothing in this file touches the network — every function is a pure,
 * synchronous, local computation.
 * ---------------------------------------------------------------------------
 */

const LSUtils = (() => {

  /** Escape a string for safe insertion into HTML. */
  function escapeHTML(str) {
    if (typeof str !== 'string') return '';
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /** Shannon entropy (bits/char) of a string — used to flag randomized paths. */
  function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freq = new Map();
    for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
    let entropy = 0;
    const len = str.length;
    for (const count of freq.values()) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
    return Math.round(entropy * 100) / 100;
  }

  /** Count how many times a URL appears to be percent-encoded (nested encoding). */
  function encodingDepth(str) {
    let depth = 0;
    let current = str;
    for (let i = 0; i < 6; i++) {
      try {
        const decoded = decodeURIComponent(current);
        if (decoded === current) break;
        depth++;
        current = decoded;
      } catch (e) {
        break;
      }
    }
    return { depth, finalDecoded: current };
  }

  /** Detect a base64-looking substring (heuristic, not a validator). */
  function looksLikeBase64(str) {
    if (!str || str.length < 12) return false;
    const b64 = /^[A-Za-z0-9+/_-]{12,}={0,2}$/;
    return b64.test(str);
  }

  function tryBase64Decode(str) {
    try {
      const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
      const decoded = atob(normalized);
      // Only treat as "real" base64 if it decodes to mostly printable text
      const printable = decoded.replace(/[^\x20-\x7E]/g, '').length / Math.max(decoded.length, 1);
      return printable > 0.85 ? decoded : null;
    } catch (e) {
      return null;
    }
  }

  /** Detect hex-encoded runs like %68%74%74%70 or raw 0x style hex blobs. */
  function looksLikeHex(str) {
    if (!str || str.length < 8) return false;
    return /^[0-9a-fA-F]{8,}$/.test(str) && str.length % 2 === 0;
  }

  /** Detect unicode escape sequences \uXXXX. */
  function hasUnicodeEscapes(str) {
    return /\\u[0-9a-fA-F]{4}/.test(str);
  }

  /** Is the host a syntactically valid IPv4 address? */
  function isIPv4(host) {
    const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return false;
    return m.slice(1).every(part => Number(part) >= 0 && Number(part) <= 255);
  }

  /** Is the host a bracketed IPv6 literal, e.g. [::1]? */
  function isIPv6(host) {
    return /^\[[0-9a-fA-F:]+\]$/.test(host);
  }

  /** Very small private/reserved IPv4 range table (RFC 1918 + loopback + link-local). */
  function isPrivateIPv4(host) {
    if (!isIPv4(host)) return false;
    const [a, b] = host.split('.').map(Number);
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 0) return true;
    return false;
  }

  /** Levenshtein edit distance — used for look-alike / homograph domain comparisons. */
  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(
          dp[i - 1][j] + 1,
          dp[i][j - 1] + 1,
          dp[i - 1][j - 1] + cost
        );
      }
    }
    return dp[m][n];
  }

  /** Similarity percentage (0-100) between two strings based on edit distance. */
  function similarityScore(a, b) {
    if (!a && !b) return 100;
    const dist = levenshtein(a, b);
    const maxLen = Math.max(a.length, b.length, 1);
    return Math.round((1 - dist / maxLen) * 100);
  }

  /** Format bytes/length numbers with thousands separators. */
  function formatNumber(n) {
    return Number(n).toLocaleString('en-US');
  }

  /** ISO timestamp for reports. */
  function nowISO() {
    return new Date().toISOString();
  }

  /** Trigger a browser download of a text blob. */
  function downloadTextFile(filename, content, mime = 'text/plain') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  /** Copy text to clipboard, resolving true/false. */
  async function copyToClipboard(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      // Fallback for older browsers / insecure contexts
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch (err) { ok = false; }
      document.body.removeChild(ta);
      return ok;
    }
  }

  /** Debounce helper for input handlers. */
  function debounce(fn, wait = 200) {
    let t;
    return (...args) => {
      clearTimeout(t);
      t = setTimeout(() => fn(...args), wait);
    };
  }

  /** Extract candidate URLs from arbitrary block of text (for file drag/drop). */
  function extractURLs(text) {
    const regex = /\b((?:https?|ftp|file):\/\/[^\s"'<>()]+|www\.[^\s"'<>()]+)/gi;
    const matches = text.match(regex) || [];
    const cleaned = matches.map(u => u.replace(/[.,;:!?)]+$/g, ''));
    return Array.from(new Set(cleaned));
  }

  return {
    escapeHTML,
    shannonEntropy,
    encodingDepth,
    looksLikeBase64,
    tryBase64Decode,
    looksLikeHex,
    hasUnicodeEscapes,
    isIPv4,
    isIPv6,
    isPrivateIPv4,
    levenshtein,
    similarityScore,
    formatNumber,
    nowISO,
    downloadTextFile,
    copyToClipboard,
    debounce,
    extractURLs
  };
})();
