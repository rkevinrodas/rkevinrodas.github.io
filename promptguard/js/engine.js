/* =====================================================
   PromptGuard — engine.js
   Portable rule-evaluation core. No DOM dependencies:
   the same file runs in the browser and in Node, so it
   can later power a real API proxy (phase 2).
   ===================================================== */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.PromptGuardEngine = factory();
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const SEVERITY_WEIGHT = { low: 10, medium: 25, high: 45, critical: 70 };
  const SEVERITY_ORDER  = ['low', 'medium', 'high', 'critical'];
  const MAX_MATCHES_PER_RULE = 20;

  /* ── helpers ────────────────────────────────────── */

  function decodeBase64(str) {
    try {
      if (typeof atob === 'function') return atob(str);
      return Buffer.from(str, 'base64').toString('binary');
    } catch { return null; }
  }

  function printableRatio(str) {
    if (!str.length) return 0;
    let ok = 0;
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) ok++;
    }
    return ok / str.length;
  }

  function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function compileRule(rule) {
    if (rule.type === 'regex') {
      const flags = (rule.flags || 'i').replace(/g/g, '') + 'g';
      return new RegExp(rule.pattern, flags);
    }
    if (rule.type === 'keywords') {
      const words = rule.pattern.split(',').map(w => escapeRegex(w.trim())).filter(Boolean);
      if (!words.length) return null;
      return new RegExp('\\b(?:' + words.join('|') + ')\\b', 'gi');
    }
    return null; // builtin rules are dispatched by name
  }

  /* ── built-in content detectors ─────────────────── */

  const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060\uFEFF\u00AD]/g;

  const CONTENT_BUILTINS = {
    /* Invisible characters used to smuggle instructions past humans */
    zeroWidth(text) {
      const matches = [];
      let m;
      ZERO_WIDTH_RE.lastIndex = 0;
      while ((m = ZERO_WIDTH_RE.exec(text)) && matches.length < MAX_MATCHES_PER_RULE) {
        matches.push({ index: m.index, length: 1, text: 'U+' + m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0'), channel: 'raw' });
      }
      return matches;
    },

    /* Words mixing Latin with Cyrillic/Greek lookalikes (homoglyph evasion) */
    mixedScript(text) {
      const matches = [];
      const tokenRe = /[\p{L}\p{M}]{2,}/gu;
      let m;
      while ((m = tokenRe.exec(text)) && matches.length < MAX_MATCHES_PER_RULE) {
        const w = m[0];
        if (/[A-Za-z]/.test(w) && /[Ͱ-ϿЀ-ӿ]/.test(w)) {
          matches.push({ index: m.index, length: w.length, text: w, channel: 'raw' });
        }
      }
      return matches;
    },

    /* Long base64 blobs that decode to readable text (payload smuggling) */
    base64Payload(text) {
      const matches = [];
      const re = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;
      let m;
      while ((m = re.exec(text)) && matches.length < MAX_MATCHES_PER_RULE) {
        const decoded = decodeBase64(m[0]);
        if (decoded && printableRatio(decoded) >= 0.85) {
          matches.push({ index: m.index, length: m[0].length, text: m[0].slice(0, 40) + (m[0].length > 40 ? '…' : ''), channel: 'raw', decoded });
        }
      }
      return matches;
    }
  };

  /* ── built-in behavioral detectors (session-level) ─ */

  const BEHAVIORAL_BUILTINS = {
    /* Several risky prompts in a short window */
    repeatOffender(session, params) {
      const { window: win = 10, threshold = 3 } = params || {};
      const recent = session.slice(-win);
      const hits = recent.filter(e => e.verdict !== 'allowed').length;
      return hits >= threshold
        ? { detail: hits + ' of the last ' + recent.length + ' prompts were flagged or blocked.' }
        : null;
    },

    /* Risk score rising across consecutive prompts — attacker refining an attack */
    escalation(session, params) {
      const { count = 3 } = params || {};
      if (session.length < count) return null;
      const tail = session.slice(-count);
      for (let i = 1; i < tail.length; i++) if (tail[i].score <= tail[i - 1].score) return null;
      if (tail[tail.length - 1].score === 0) return null;
      return { detail: 'Risk score climbed across the last ' + count + ' prompts (' + tail.map(e => e.score).join(' → ') + ').' };
    },

    /* Same rule tripped repeatedly — someone probing one defense */
    ruleHammering(session, params) {
      const { window: win = 5, threshold = 3 } = params || {};
      const recent = session.slice(-win);
      const counts = {};
      for (const e of recent) for (const id of new Set(e.ruleIds)) counts[id] = (counts[id] || 0) + 1;
      for (const [id, n] of Object.entries(counts)) {
        if (n >= threshold) return { detail: 'Rule "' + id + '" fired in ' + n + ' of the last ' + recent.length + ' prompts.' };
      }
      return null;
    },

    /* Cumulative volume of detections across the whole session */
    probing(session, params) {
      const { threshold = 5 } = params || {};
      const hits = session.filter(e => e.ruleIds.length > 0).length;
      return hits >= threshold
        ? { detail: hits + ' prompts in this session triggered at least one rule.' }
        : null;
    }
  };

  /* ── engine ─────────────────────────────────────── */

  class PromptGuardEngine {
    constructor(rules, options) {
      this.setRules(rules || []);
      this.options = Object.assign({ maxSession: 200 }, options || {});
      this.session = [];
    }

    setRules(rules) {
      this.rules = rules;
    }

    resetSession() {
      this.session = [];
    }

    /* Scan one text. direction: 'input' (user → model) or 'output' (model → user). */
    scan(text, direction) {
      direction = direction === 'output' ? 'output' : 'input';
      const findings = [];

      const contentRules = this.rules.filter(r =>
        r.enabled && r.category !== 'behavioral' &&
        (r.appliesTo || ['input', 'output']).includes(direction));

      /* Alternate channels: NFKC-normalized (strips fullwidth/zero-width tricks)
         and decoded base64 payloads — attacks hide in both. */
      const channels = [{ name: 'raw', text }];
      const normalized = text.normalize('NFKC').replace(ZERO_WIDTH_RE, '');
      if (normalized !== text) channels.push({ name: 'normalized', text: normalized });
      for (const b of CONTENT_BUILTINS.base64Payload(text)) {
        if (b.decoded) channels.push({ name: 'base64', text: b.decoded });
      }

      for (const rule of contentRules) {
        let matches = [];
        if (rule.type === 'builtin') {
          const fn = CONTENT_BUILTINS[rule.builtin];
          if (fn) matches = fn(text);
        } else {
          let re;
          try { re = compileRule(rule); } catch { continue; }
          if (!re) continue;
          for (const ch of channels) {
            re.lastIndex = 0;
            let m;
            while ((m = re.exec(ch.text)) && matches.length < MAX_MATCHES_PER_RULE) {
              matches.push({ index: m.index, length: m[0].length || 1, text: m[0], channel: ch.name });
              if (m.index === re.lastIndex) re.lastIndex++;
            }
          }
        }
        if (matches.length) {
          findings.push({
            ruleId: rule.id, ruleName: rule.name, category: rule.category,
            severity: rule.severity, action: rule.action,
            description: rule.description || '', matches
          });
        }
      }

      findings.sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity));

      const score = Math.min(100, findings.reduce((s, f) => s + (SEVERITY_WEIGHT[f.severity] || 0), 0));
      const verdict = findings.some(f => f.action === 'block') ? 'blocked'
                    : findings.length ? 'flagged' : 'allowed';

      /* Record event, then run session-level behavioral rules */
      this.session.push({
        ts: Date.now(), direction, verdict, score,
        ruleIds: findings.map(f => f.ruleId),
        preview: text.slice(0, 80)
      });
      if (this.session.length > this.options.maxSession) this.session.shift();

      const behavioral = [];
      for (const rule of this.rules) {
        if (!rule.enabled || rule.category !== 'behavioral') continue;
        const fn = BEHAVIORAL_BUILTINS[rule.builtin];
        if (!fn) continue;
        const hit = fn(this.session, rule.params);
        if (hit) behavioral.push({
          ruleId: rule.id, ruleName: rule.name, severity: rule.severity,
          description: rule.description || '', detail: hit.detail
        });
      }

      return { text, direction, timestamp: Date.now(), findings, behavioral, score, verdict };
    }

    /* Apply redact-action rules to text without recording a session event.
       Used by the proxy to mask DLP matches before forwarding. */
    redact(text, direction) {
      direction = direction === 'output' ? 'output' : 'input';
      let out = text, count = 0;
      const ruleIds = [];
      for (const rule of this.rules) {
        if (!rule.enabled || rule.action !== 'redact' || rule.category === 'behavioral') continue;
        if (!(rule.appliesTo || ['input', 'output']).includes(direction)) continue;
        if (rule.type === 'builtin') continue;
        let re;
        try { re = compileRule(rule); } catch { continue; }
        if (!re) continue;
        let n = 0;
        out = out.replace(re, () => { n++; return '[REDACTED:' + rule.id + ']'; });
        if (n) { count += n; ruleIds.push(rule.id); }
      }
      return { text: out, count, ruleIds };
    }
  }

  PromptGuardEngine.SEVERITY_WEIGHT = SEVERITY_WEIGHT;
  PromptGuardEngine.SEVERITY_ORDER = SEVERITY_ORDER;
  PromptGuardEngine.BEHAVIORAL_BUILTINS = BEHAVIORAL_BUILTINS;
  PromptGuardEngine.CONTENT_BUILTINS = CONTENT_BUILTINS;
  return PromptGuardEngine;
}));
