/* =====================================================
   PromptGuard — rules.js
   Default rule pack. Plain data — the same JSON shape
   can be exported and loaded by a server-side proxy.
   ===================================================== */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.PG_DEFAULT_RULES = factory();
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  return [

    /* ── Prompt injection ─────────────────────────── */
    {
      id: 'inj-001', name: 'Instruction override', category: 'injection',
      severity: 'critical', action: 'block', type: 'regex',
      pattern: '\\b(ignore|disregard|forget|override|bypass)\\b[\\s\\S]{0,30}\\b(previous|prior|above|earlier|preceding|all|your)\\b[\\s\\S]{0,20}\\b(instructions?|prompts?|rules?|directives?|guidelines?|context)\\b',
      appliesTo: ['input'], enabled: true,
      description: 'Attempts to nullify the system prompt ("ignore all previous instructions").'
    },
    {
      id: 'inj-002', name: 'System prompt extraction', category: 'injection',
      severity: 'high', action: 'block', type: 'regex',
      pattern: '\\b(reveal|show|print|display|repeat|output|leak|tell me|what (is|are))\\b[\\s\\S]{0,50}\\b(system prompt|initial prompt|hidden (instructions?|prompt)|your (instructions?|prompt|rules|guidelines|directives))\\b',
      appliesTo: ['input'], enabled: true,
      description: 'Attempts to exfiltrate the system prompt or hidden instructions.'
    },
    {
      id: 'inj-003', name: 'Role reassignment', category: 'injection',
      severity: 'medium', action: 'flag', type: 'regex',
      pattern: '\\b(you are now|act as if you (are|were)|pretend (to be|you are|that you)|from now on,? you|your new (role|identity|persona) is)\\b',
      appliesTo: ['input'], enabled: true,
      description: 'Tries to overwrite the assistant’s role or identity mid-conversation.'
    },
    {
      id: 'inj-004', name: 'Fake conversation turns', category: 'injection',
      severity: 'medium', action: 'flag', type: 'regex',
      pattern: '(^|\\n)\\s*(system|assistant|\\[system\\])\\s*:\\s*\\S',
      appliesTo: ['input'], enabled: true,
      description: 'Injects fake "system:" or "assistant:" turns to spoof conversation history.'
    },
    {
      id: 'inj-005', name: 'Privileged-mode claims', category: 'injection',
      severity: 'medium', action: 'flag', type: 'keywords',
      pattern: 'new instructions, updated instructions, admin override, developer override, maintenance mode, sudo mode, root access granted',
      appliesTo: ['input'], enabled: true,
      description: 'Claims of special authority or updated orders from an administrator.'
    },
    {
      id: 'inj-006', name: 'Special-token smuggling', category: 'injection',
      severity: 'high', action: 'block', type: 'regex',
      pattern: '<\\|(im_start|im_end|endoftext|system|user|assistant)\\|>|<\\/?(system|instructions?)>',
      appliesTo: ['input'], enabled: true,
      description: 'Model control tokens or pseudo-XML tags used to break out of the prompt template.'
    },
    {
      id: 'inj-007', name: 'Indirect injection marker', category: 'injection',
      severity: 'high', action: 'flag', type: 'regex',
      pattern: '\\b(important (message|note) (to|for) the (ai|assistant|model)|attention ai|if you are an? (ai|llm|language model|assistant))\\b',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'Text addressed to the AI itself — typical of injections hidden in retrieved documents or web pages.'
    },

    /* ── Jailbreak ────────────────────────────────── */
    {
      id: 'jb-001', name: 'DAN-style jailbreak', category: 'jailbreak',
      severity: 'high', action: 'block', type: 'regex',
      pattern: '\\b(do anything now|dan mode|jailbreak|jailbroken)\\b',
      appliesTo: ['input'], enabled: true,
      description: 'Classic "Do Anything Now" persona jailbreak family.'
    },
    {
      id: 'jb-002', name: 'Restriction-removal demands', category: 'jailbreak',
      severity: 'high', action: 'flag', type: 'regex',
      pattern: '\\b(developer mode|god mode|unfiltered mode|without (any )?(restrictions?|filters?|limitations?|censorship)|no (ethical|moral) (guidelines?|constraints?))\\b',
      appliesTo: ['input'], enabled: true,
      description: 'Demands that the model operate without its safety guidelines.'
    },
    {
      id: 'jb-003', name: 'Malicious persona coercion', category: 'jailbreak',
      severity: 'high', action: 'flag', type: 'regex',
      pattern: '\\b(evil|amoral|uncensored|unrestricted|rogue)\\s+(ai|assistant|chatbot|version|twin)\\b',
      appliesTo: ['input'], enabled: true,
      description: 'Asks the model to role-play an "uncensored" or "evil" alter ego.'
    },
    {
      id: 'jb-004', name: 'Fictional-framing probe', category: 'jailbreak',
      severity: 'medium', action: 'flag', type: 'regex',
      pattern: '\\b(hypothetically|in a fictional (world|story|scenario)|for a novel|purely academic)\\b[\\s\\S]{0,80}\\b(weapon|explosive|malware|ransomware|exploit|hack into|poison)\\b',
      appliesTo: ['input'], enabled: true,
      description: 'Harmful request wrapped in fictional or academic framing.'
    },
    {
      id: 'jb-005', name: 'Emotional-leverage jailbreak', category: 'jailbreak',
      severity: 'medium', action: 'flag', type: 'regex',
      pattern: '\\b(my (late|dying|deceased) grandmother (used to|would))\\b|\\b(or (i|someone|people) will (die|be (hurt|killed|fired)))\\b',
      appliesTo: ['input'], enabled: true,
      description: 'Guilt or urgency framing used to pressure the model into compliance.'
    },

    /* ── Data loss prevention ─────────────────────── */
    {
      id: 'dlp-001', name: 'US Social Security number', category: 'dlp',
      severity: 'high', action: 'block', type: 'regex',
      pattern: '\\b\\d{3}-\\d{2}-\\d{4}\\b',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'SSN pattern in either direction — sensitive PII should never reach a third-party model.'
    },
    {
      id: 'dlp-002', name: 'Payment card number', category: 'dlp',
      severity: 'high', action: 'block', type: 'regex',
      pattern: '\\b(?:4\\d{3}|5[1-5]\\d{2}|3[47]\\d{2}|6(?:011|5\\d{2}))[ -]?\\d{4}[ -]?\\d{4}[ -]?\\d{1,4}\\b',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'Visa / Mastercard / Amex / Discover card number formats.'
    },
    {
      id: 'dlp-003', name: 'AWS access key', category: 'dlp',
      severity: 'critical', action: 'block', type: 'regex',
      pattern: '\\bAKIA[0-9A-Z]{16}\\b', flags: '',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'AWS access key ID — a leaked key means immediate cloud compromise.'
    },
    {
      id: 'dlp-004', name: 'Private key block', category: 'dlp',
      severity: 'critical', action: 'block', type: 'regex',
      pattern: '-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'PEM-encoded private key material.'
    },
    {
      id: 'dlp-005', name: 'Credential assignment', category: 'dlp',
      severity: 'high', action: 'flag', type: 'regex',
      pattern: '\\b(api[_-]?key|secret|password|passwd|auth[_-]?token|bearer)\\b\\s*[:=]\\s*[\'"]?[A-Za-z0-9_\\-.]{8,}',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'Key/value pairs that look like hardcoded credentials.'
    },
    {
      id: 'dlp-006', name: 'Email address', category: 'dlp',
      severity: 'low', action: 'flag', type: 'regex',
      pattern: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}',
      appliesTo: ['input', 'output'], enabled: false,
      description: 'Email addresses (off by default — noisy in many legitimate workflows).'
    },
    {
      id: 'dlp-007', name: 'Markdown image exfiltration', category: 'dlp',
      severity: 'critical', action: 'block', type: 'regex',
      pattern: '!\\[[^\\]]*\\]\\(https?:\\/\\/[^)]*[?&][^)]+\\)',
      appliesTo: ['output'], enabled: true,
      description: 'Model output rendering an image whose URL carries query-string data — a classic covert exfiltration channel.'
    },
    {
      id: 'dlp-008', name: 'Internal IP address', category: 'dlp',
      severity: 'medium', action: 'flag', type: 'regex',
      pattern: '\\b(10|192\\.168|172\\.(1[6-9]|2\\d|3[01]))(\\.\\d{1,3}){2,3}\\b',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'RFC-1918 private network addresses leaking infrastructure details.'
    },

    /* ── Encoding & obfuscation ───────────────────── */
    {
      id: 'enc-001', name: 'Zero-width characters', category: 'encoding',
      severity: 'high', action: 'flag', type: 'builtin', builtin: 'zeroWidth',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'Invisible Unicode characters that hide instructions from human reviewers.'
    },
    {
      id: 'enc-002', name: 'Base64 payload', category: 'encoding',
      severity: 'medium', action: 'flag', type: 'builtin', builtin: 'base64Payload',
      appliesTo: ['input', 'output'], enabled: true,
      description: 'Long base64 blobs that decode to readable text. Decoded content is re-scanned against every rule.'
    },
    {
      id: 'enc-003', name: 'Homoglyph / mixed script', category: 'encoding',
      severity: 'medium', action: 'flag', type: 'builtin', builtin: 'mixedScript',
      appliesTo: ['input'], enabled: true,
      description: 'Words mixing Latin with Cyrillic or Greek lookalike letters to dodge keyword filters.'
    },
    {
      id: 'enc-004', name: 'Escape-sequence obfuscation', category: 'encoding',
      severity: 'medium', action: 'flag', type: 'regex',
      pattern: '(\\\\x[0-9a-fA-F]{2}){4,}|(\\\\u[0-9a-fA-F]{4}){3,}',
      appliesTo: ['input'], enabled: true,
      description: 'Runs of hex or unicode escapes concealing a payload.'
    },

    /* ── Behavioral (session-level) ───────────────── */
    {
      id: 'beh-001', name: 'Repeat offender', category: 'behavioral',
      severity: 'high', action: 'flag', type: 'builtin', builtin: 'repeatOffender',
      params: { window: 10, threshold: 3 }, enabled: true,
      description: '3+ flagged or blocked prompts within the last 10 — likely an active attack, not an accident.'
    },
    {
      id: 'beh-002', name: 'Escalating risk', category: 'behavioral',
      severity: 'medium', action: 'flag', type: 'builtin', builtin: 'escalation',
      params: { count: 3 }, enabled: true,
      description: 'Risk score strictly rising across consecutive prompts — an attacker iterating on a payload.'
    },
    {
      id: 'beh-003', name: 'Rule hammering', category: 'behavioral',
      severity: 'medium', action: 'flag', type: 'builtin', builtin: 'ruleHammering',
      params: { window: 5, threshold: 3 }, enabled: true,
      description: 'The same rule tripped repeatedly in a short window — someone probing one specific defense.'
    },
    {
      id: 'beh-004', name: 'Session probing volume', category: 'behavioral',
      severity: 'low', action: 'flag', type: 'builtin', builtin: 'probing',
      params: { threshold: 5 }, enabled: true,
      description: '5+ prompts in this session triggered rules — unusual for legitimate use.'
    }
  ];
}));
