/**
 * script.js — Password Strength Analyzer
 *
 * Modular JavaScript with the following modules:
 *  - ThemeManager       : Dark/Light mode toggle & persistence
 *  - PasswordAnalyzer   : Real-time strength analysis (client-side)
 *  - ServerAnalyzer     : PHP API integration
 *  - PasswordGenerator  : Secure random password generation
 *  - HistoryManager     : Password history loading & display
 *  - ToastManager       : Toast notification system
 *  - UIManager          : DOM helpers, reuse warning, reset
 *  - App                : Bootstrap & event binding
 *
 * Security:
 *  - Passwords are never logged or sent as plaintext (except to server
 *    via HTTPS for hashing — clearly communicated to user)
 *  - XSS prevention via textContent (never innerHTML for user data)
 *  - Input validation before any network request
 */

'use strict';

/* ════════════════════════════════════════════════════════════
   MODULE 1: THEME MANAGER
   ════════════════════════════════════════════════════════════ */
const ThemeManager = (() => {
  const STORAGE_KEY = 'psa_theme';
  const DARK  = 'dark';
  const LIGHT = 'light';

  let currentTheme = DARK;

  /**
   * Apply a theme to the document root.
   * @param {string} theme - 'dark' | 'light'
   */
  function applyTheme(theme) {
    currentTheme = theme;
    document.documentElement.setAttribute('data-theme', theme);

    const icon = document.getElementById('theme-icon');
    if (icon) icon.textContent = theme === DARK ? '🌙' : '☀️';

    localStorage.setItem(STORAGE_KEY, theme);
  }

  /** Toggle between dark and light. */
  function toggle() {
    applyTheme(currentTheme === DARK ? LIGHT : DARK);
  }

  /** Initialize from localStorage or system preference. */
  function init() {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === LIGHT || saved === DARK) {
      applyTheme(saved);
    } else {
      const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
      applyTheme(prefersDark ? DARK : LIGHT);
    }
  }

  return { init, toggle, getTheme: () => currentTheme };
})();

/* ════════════════════════════════════════════════════════════
   MODULE 2: TOAST MANAGER
   ════════════════════════════════════════════════════════════ */
const ToastManager = (() => {
  const TYPES = {
    success: { icon: '✅', cls: 'toast-success' },
    error:   { icon: '❌', cls: 'toast-error'   },
    warning: { icon: '⚠️', cls: 'toast-warning'  },
    info:    { icon: 'ℹ️', cls: 'toast-info'     },
  };

  let container = null;

  function getContainer() {
    if (!container) {
      container = document.getElementById('toast-container');
    }
    return container;
  }

  /**
   * Show a toast notification.
   * @param {string} message - Text to display
   * @param {'success'|'error'|'warning'|'info'} type
   * @param {number} duration - Auto-dismiss after ms (0 = persistent)
   */
  function show(message, type = 'info', duration = 3500) {
    const cfg = TYPES[type] || TYPES.info;
    const c   = getContainer();
    if (!c) return;

    const toast = document.createElement('div');
    toast.className = `toast ${cfg.cls}`;
    toast.setAttribute('role', 'alert');
    toast.setAttribute('aria-live', 'polite');

    const iconEl = document.createElement('span');
    iconEl.className = 'toast-icon';
    iconEl.textContent = cfg.icon;

    const msgEl = document.createElement('span');
    msgEl.className = 'toast-msg';
    msgEl.textContent = message; // Safe — textContent, not innerHTML

    toast.append(iconEl, msgEl);
    c.appendChild(toast);

    if (duration > 0) {
      setTimeout(() => dismiss(toast), duration);
    }

    return toast;
  }

  function dismiss(toast) {
    if (!toast || !toast.parentNode) return;
    toast.classList.add('toast-exit');
    toast.addEventListener('animationend', () => toast.remove(), { once: true });
  }

  return { show };
})();

/* ════════════════════════════════════════════════════════════
   MODULE 3: PASSWORD ANALYZER (Client-side)
   ════════════════════════════════════════════════════════════ */
const PasswordAnalyzer = (() => {
  // Common passwords list (client-side subset for instant feedback)
  const COMMON_PASSWORDS = new Set([
    'password','123456','password123','admin','letmein','qwerty','monkey',
    '1234567890','dragon','master','123456789','pass','test','love','hello',
    'welcome','shadow','sunshine','princess','admin123','superman','batman',
    'football','iloveyou','trustno1','starwars','abc123','pass123','login',
    'default','root','toor','guest','user','changeme','secret','hunter2',
    '1q2w3e4r','qwerty123','123123','111111','654321','000000',
  ]);

  // Common dictionary words to detect
  const DICT_WORDS = [
    'pass','word','love','hate','life','time','home','work','name','game',
    'play','test','user','admin','root','host','mail','news','help','info',
    'data','code','dark','light','blue','black','white','green','fire',
    'star','moon','sun','cat','dog','baby','cool','nice','best','real',
  ];

  /**
   * Analyze a password and return a full result object.
   * @param {string} pwd - Raw password string
   * @returns {object} Analysis result
   */
  function analyze(pwd) {
    const len = pwd.length;

    if (len === 0) {
      return buildResult(pwd, {});
    }

    const checks = {
      hasMinLength:     len >= 8,
      hasUppercase:     /[A-Z]/.test(pwd),
      hasLowercase:     /[a-z]/.test(pwd),
      hasNumbers:       /[0-9]/.test(pwd),
      hasSpecial:       /[^a-zA-Z0-9]/.test(pwd),
      noRepeated:       !hasRepeated(pwd),
      noSequential:     !hasSequential(pwd),
      notCommon:        !COMMON_PASSWORDS.has(pwd.toLowerCase()),
      noDictionaryWord: !hasDictWord(pwd),
    };

    return buildResult(pwd, checks);
  }

  /** Check for 3+ repeated characters in a row. */
  function hasRepeated(pwd) {
    return /(.)\1{2,}/.test(pwd);
  }

  /** Check for ascending/descending sequences of 3+ chars. */
  function hasSequential(pwd) {
    for (let i = 0; i < pwd.length - 2; i++) {
      const a = pwd.charCodeAt(i);
      const b = pwd.charCodeAt(i + 1);
      const c = pwd.charCodeAt(i + 2);
      if ((b === a + 1 && c === b + 1) || (b === a - 1 && c === b - 1)) {
        return true;
      }
    }
    return false;
  }

  /** Check if password contains a dictionary word. */
  function hasDictWord(pwd) {
    const lower = pwd.toLowerCase();
    return DICT_WORDS.some(w => lower.includes(w));
  }

  /** Calculate character pool size. */
  function poolSize(pwd) {
    let pool = 0;
    if (/[a-z]/.test(pwd))     pool += 26;
    if (/[A-Z]/.test(pwd))     pool += 26;
    if (/[0-9]/.test(pwd))     pool += 10;
    if (/[^a-zA-Z0-9]/.test(pwd)) pool += 32;
    return pool;
  }

  /** Calculate entropy in bits. */
  function entropy(pwd) {
    const pool = poolSize(pwd);
    if (!pool) return 0;
    return Math.round(pwd.length * Math.log2(pool) * 100) / 100;
  }

  /** Estimate crack time from entropy. */
  function crackTime(bits) {
    const guessesPerSec = 1e10; // 10 billion/sec (GPU cluster)
    const combos        = Math.pow(2, bits);
    const seconds       = combos / guessesPerSec / 2;

    if (seconds < 1)       return '< 1 second';
    if (seconds < 60)      return `${Math.round(seconds)} seconds`;
    if (seconds < 3600)    return `${Math.round(seconds / 60)} minutes`;
    if (seconds < 86400)   return `${(seconds / 3600).toFixed(1)} hours`;
    if (seconds < 2592000) return `${Math.round(seconds / 86400)} days`;
    if (seconds < 31536000)return `${Math.round(seconds / 2592000)} months`;
    if (seconds < 3.15e10) return `${Math.round(seconds / 31536000)} years`;
    return 'Centuries';
  }

  /** Calculate 0–100 score from checks and entropy. */
  function score(checks, bits, len) {
    let s = 0;
    if (checks.hasMinLength)     s += 10;
    if (checks.hasUppercase)     s += 8;
    if (checks.hasLowercase)     s += 8;
    if (checks.hasNumbers)       s += 8;
    if (checks.hasSpecial)       s += 12;
    if (checks.noRepeated)       s += 5;
    if (checks.noSequential)     s += 5;
    if (checks.notCommon)        s += 2;
    if (checks.noDictionaryWord) s += 2;

    if (len >= 12) s += 5;
    if (len >= 16) s += 5;
    if (len >= 20) s += 5;
    if (len >= 24) s += 5;

    if (bits >= 40)  s += 5;
    if (bits >= 60)  s += 5;
    if (bits >= 80)  s += 5;
    if (bits >= 100) s += 5;

    if (!checks.notCommon)        s -= 15;
    if (!checks.noRepeated)       s -= 5;
    if (!checks.noSequential)     s -= 5;
    if (!checks.noDictionaryWord) s -= 3;

    return Math.max(0, Math.min(100, s));
  }

  /** Map score to label. */
  function label(s) {
    if (s < 20) return 'Very Weak';
    if (s < 40) return 'Weak';
    if (s < 60) return 'Medium';
    if (s < 80) return 'Strong';
    return 'Very Strong';
  }

  /** Generate improvement suggestions. */
  function suggestions(checks, len) {
    const list = [];
    if (len === 0)                        list.push({ text: 'Start typing a password to see analysis.', ok: false });
    if (len > 0 && len < 8)               list.push({ text: 'Too short — use at least 8 characters.', ok: false });
    if (!checks.hasUppercase)             list.push({ text: 'Add uppercase letters (A–Z).', ok: false });
    if (!checks.hasLowercase)             list.push({ text: 'Add lowercase letters (a–z).', ok: false });
    if (!checks.hasNumbers)               list.push({ text: 'Include at least one number.', ok: false });
    if (!checks.hasSpecial)               list.push({ text: 'Add special characters: !@#$%^&*', ok: false });
    if (len < 12)                         list.push({ text: 'Aim for 12+ characters.', ok: false });
    if (!checks.noRepeated)               list.push({ text: 'Avoid repeating characters (e.g. aaa).', ok: false });
    if (!checks.noSequential)             list.push({ text: 'Avoid sequential patterns (e.g. 1234, abcd).', ok: false });
    if (!checks.notCommon)                list.push({ text: 'This is a very common password!', ok: false });
    if (!checks.noDictionaryWord)         list.push({ text: 'Avoid dictionary words.', ok: false });
    if (list.length === 0)                list.push({ text: '🎉 Excellent! Your password meets all criteria.', ok: true });
    return list;
  }

  /** Assemble the full result. */
  function buildResult(pwd, checks) {
    const len   = pwd.length;
    const bits  = entropy(pwd);
    const s     = len > 0 ? score(checks, bits, len) : 0;

    return {
      checks,
      score:       s,
      label:       len > 0 ? label(s) : 'Empty',
      entropy:     bits,
      crackTime:   crackTime(bits),
      length:      len,
      charPool:    poolSize(pwd),
      suggestions: suggestions(checks, len),
    };
  }

  return { analyze };
})();

/* ════════════════════════════════════════════════════════════
   MODULE 4: PASSWORD GENERATOR
   ════════════════════════════════════════════════════════════ */
const PasswordGenerator = (() => {
  const CHARS = {
    upper:   'ABCDEFGHJKLMNPQRSTUVWXYZ',
    upperFull:'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower:   'abcdefghjkmnpqrstuvwxyz',
    lowerFull:'abcdefghijklmnopqrstuvwxyz',
    numbers: '23456789',
    numbersFull: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{}|;:,.<>?',
  };

  // Similar chars to exclude when that option is checked
  const SIMILAR = new Set(['i','I','l','L','o','O','0','1','|','`','\'']);

  /**
   * Generate a secure random password.
   * @param {object} opts
   * @param {number}  opts.length          - 8–32
   * @param {boolean} opts.upper           - include uppercase
   * @param {boolean} opts.lower           - include lowercase
   * @param {boolean} opts.numbers         - include numbers
   * @param {boolean} opts.symbols         - include symbols
   * @param {boolean} opts.excludeSimilar  - exclude similar chars
   * @returns {string} Generated password
   */
  function generate({ length = 16, upper = true, lower = true, numbers = true, symbols = true, excludeSimilar = false }) {
    let charset = '';

    // Build character set
    if (upper)   charset += excludeSimilar ? CHARS.upper   : CHARS.upperFull;
    if (lower)   charset += excludeSimilar ? CHARS.lower   : CHARS.lowerFull;
    if (numbers) charset += excludeSimilar ? CHARS.numbers : CHARS.numbersFull;
    if (symbols) charset += CHARS.symbols;

    // Remove similar chars from full charset if requested
    if (excludeSimilar) {
      charset = [...charset].filter(c => !SIMILAR.has(c)).join('');
    }

    if (!charset) return '';

    // Ensure at least one character from each required set
    const required = [];
    if (upper   && charset.match(/[A-Z]/)) required.push(randomFrom(charset.match(/[A-Z]/g).join('')));
    if (lower   && charset.match(/[a-z]/)) required.push(randomFrom(charset.match(/[a-z]/g).join('')));
    if (numbers && charset.match(/[0-9]/)) required.push(randomFrom(charset.match(/[0-9]/g).join('')));
    if (symbols && charset.match(/[^a-zA-Z0-9]/)) required.push(randomFrom(charset.match(/[^a-zA-Z0-9]/g).join('')));

    // Fill remaining length
    const remaining = length - required.length;
    const random = Array.from({ length: remaining }, () => randomFrom(charset));

    // Shuffle using crypto random
    const all = [...required, ...random];
    return cryptoShuffle(all).join('');
  }

  /** Pick a random character from a string using crypto API. */
  function randomFrom(str) {
    const arr = new Uint32Array(1);
    let idx;
    do {
      crypto.getRandomValues(arr);
      idx = arr[0] % (Math.ceil(4294967296 / str.length) * str.length);
    } while (idx >= str.length * Math.floor(4294967296 / str.length));
    // Rejection sampling to avoid modulo bias
    return str[arr[0] % str.length];
  }

  /** Fisher-Yates shuffle using crypto API. */
  function cryptoShuffle(arr) {
    const result = [...arr];
    for (let i = result.length - 1; i > 0; i--) {
      const rand = new Uint32Array(1);
      crypto.getRandomValues(rand);
      const j = rand[0] % (i + 1);
      [result[i], result[j]] = [result[j], result[i]];
    }
    return result;
  }

  return { generate };
})();

/* ════════════════════════════════════════════════════════════
   MODULE 5: SERVER ANALYZER (PHP API calls)
   ════════════════════════════════════════════════════════════ */
const ServerAnalyzer = (() => {
  const BASE = 'php/';
  let dbConnected = false;

  /** Check if DB is reachable. */
  async function pingDB() {
    try {
      const res = await fetch(BASE + 'checkReuse.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'stats' }),
      });
      const data = await res.json();
      dbConnected = data.success === true;
    } catch {
      dbConnected = false;
    }
    updateDBStatus(dbConnected);
    return dbConnected;
  }

  /** Fetch strength analysis from PHP server. */
  async function analyze(password) {
    const res = await fetch(BASE + 'analyze.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    return res.json();
  }

  /** Save password hash to database. */
  async function saveHash(password, result) {
    const res = await fetch(BASE + 'savePassword.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        password,
        score:   result.score,
        label:   result.label,
        entropy: result.entropy,
        length:  result.length,
      }),
    });
    return res.json();
  }

  /** Check if password was previously used. */
  async function checkReuse(password) {
    const res = await fetch(BASE + 'checkReuse.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'check', password }),
    });
    return res.json();
  }

  /** Fetch session history. */
  async function fetchHistory() {
    const res = await fetch(BASE + 'checkReuse.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'history' }),
    });
    return res.json();
  }

  /** Clear session history. */
  async function clearHistory() {
    const res = await fetch(BASE + 'checkReuse.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'clear' }),
    });
    return res.json();
  }

  /** Update the DB status indicator in the UI. */
  function updateDBStatus(connected) {
    const dot  = document.getElementById('db-dot');
    const text = document.getElementById('db-status-text');
    if (dot)  dot.className  = 'db-dot ' + (connected ? 'connected' : 'disconnected');
    if (text) text.textContent = connected ? 'DB Connected' : 'DB Offline';
  }

  return { pingDB, analyze, saveHash, checkReuse, fetchHistory, clearHistory, isConnected: () => dbConnected };
})();

/* ════════════════════════════════════════════════════════════
   MODULE 6: HISTORY MANAGER
   ════════════════════════════════════════════════════════════ */
const HistoryManager = (() => {
  const LABEL_BADGE = {
    'Very Weak':   'badge-very-weak',
    'Weak':        'badge-weak',
    'Medium':      'badge-medium',
    'Strong':      'badge-strong',
    'Very Strong': 'badge-very-strong',
  };

  const LABEL_EMOJI = {
    'Very Weak':   '🔴',
    'Weak':        '🟠',
    'Medium':      '🟡',
    'Strong':      '🟢',
    'Very Strong': '🟢',
  };

  async function load() {
    const tbody = document.getElementById('history-tbody');
    const emptyEl = document.getElementById('history-empty');
    if (!tbody) return;

    try {
      const data = await ServerAnalyzer.fetchHistory();
      if (!data.success || !data.history.length) {
        showEmpty(tbody, emptyEl);
        return;
      }

      tbody.innerHTML = '';
      if (emptyEl) emptyEl.classList.add('hidden');

      data.history.forEach(row => {
        const tr = document.createElement('tr');

        const badgeCls = LABEL_BADGE[row.strength_label] || 'badge-medium';
        const emoji    = LABEL_EMOJI[row.strength_label] || '🟡';

        tr.innerHTML = `
          <td>${escapeHtml(row.id)}</td>
          <td><span class="strength-badge ${escapeHtml(badgeCls)}">${emoji} ${escapeHtml(row.strength_label)}</span></td>
          <td>${escapeHtml(String(row.strength_score))}</td>
          <td>${escapeHtml(String(row.entropy))}</td>
          <td>${escapeHtml(String(row.length))}</td>
          <td>${escapeHtml(row.created_at)}</td>
        `;
        tbody.appendChild(tr);
      });

    } catch {
      showEmpty(tbody, emptyEl, true);
    }
  }

  async function clear() {
    try {
      const data = await ServerAnalyzer.clearHistory();
      if (data.success) {
        ToastManager.show(`Cleared ${data.deleted} history records.`, 'success');
        await load();
      } else {
        ToastManager.show('Failed to clear history.', 'error');
      }
    } catch {
      ToastManager.show('Could not connect to server.', 'error');
    }
  }

  function showEmpty(tbody, emptyEl, isError = false) {
    tbody.innerHTML = '';
    if (emptyEl) {
      emptyEl.classList.remove('hidden');
      const icon = emptyEl.querySelector('.empty-icon');
      const text = emptyEl.querySelector('.empty-text');
      if (icon) icon.textContent = isError ? '⚠️' : '📋';
      if (text) text.textContent = isError
        ? 'Could not load history. Is the database connected?'
        : 'No history yet. Analyze passwords to see records here.';
    }
  }

  /** Safe HTML escaping. */
  function escapeHtml(str) {
    return String(str)
      .replace(/&/g,  '&amp;')
      .replace(/</g,  '&lt;')
      .replace(/>/g,  '&gt;')
      .replace(/"/g,  '&quot;')
      .replace(/'/g,  '&#039;');
  }

  return { load, clear };
})();

/* ════════════════════════════════════════════════════════════
   MODULE 7: UI MANAGER
   ════════════════════════════════════════════════════════════ */
const UIManager = (() => {
  /* ── Strength config ─────────────────────────────────── */
  const STRENGTH_CONFIG = {
    'Empty':      { cls: '',                emoji: '⬜', color: 'var(--text-muted)'     },
    'Very Weak':  { cls: 'str-very-weak',   emoji: '🔴', color: 'var(--clr-very-weak)'  },
    'Weak':       { cls: 'str-weak',        emoji: '🟠', color: 'var(--clr-weak)'        },
    'Medium':     { cls: 'str-medium',      emoji: '🟡', color: 'var(--clr-medium)'      },
    'Strong':     { cls: 'str-strong',      emoji: '🟢', color: 'var(--clr-strong)'      },
    'Very Strong':{ cls: 'str-very-strong', emoji: '💚', color: 'var(--clr-very-strong)' },
  };

  const CHECK_META = {
    hasMinLength:     { label: '8+ Characters',        icon: '📏' },
    hasUppercase:     { label: 'Uppercase (A–Z)',       icon: '🔡' },
    hasLowercase:     { label: 'Lowercase (a–z)',       icon: '🔤' },
    hasNumbers:       { label: 'Numbers (0–9)',         icon: '🔢' },
    hasSpecial:       { label: 'Special Characters',   icon: '✳️' },
    noRepeated:       { label: 'No Repeated Chars',    icon: '🔁' },
    noSequential:     { label: 'No Sequences',         icon: '📶' },
    notCommon:        { label: 'Not Common Password',  icon: '🚫' },
    noDictionaryWord: { label: 'No Dictionary Words',  icon: '📖' },
  };

  /** Update the strength meter with a result object. */
  function updateStrengthMeter(result) {
    const cfg   = STRENGTH_CONFIG[result.label] || STRENGTH_CONFIG['Empty'];
    const score = result.score || 0;

    // Progress bar
    const fill = document.getElementById('progress-fill');
    if (fill) {
      fill.style.width = score + '%';
      fill.className   = 'progress-fill ' + cfg.cls;
    }

    // Label
    const labelEl = document.getElementById('strength-label');
    if (labelEl) {
      labelEl.textContent = result.label;
      labelEl.style.color = cfg.color;
    }

    // Emoji
    const emojiEl = document.getElementById('strength-emoji');
    if (emojiEl) emojiEl.textContent = cfg.emoji;

    // Score number
    const scoreEl = document.getElementById('strength-score');
    if (scoreEl) scoreEl.textContent = result.length > 0 ? `${score}/100` : '—';
  }

  /** Update the checks grid. */
  function updateChecks(checks) {
    const grid = document.getElementById('checks-grid');
    if (!grid) return;

    grid.innerHTML = '';

    Object.entries(CHECK_META).forEach(([key, meta]) => {
      const passed = checks[key] ?? false;
      const item = document.createElement('div');
      item.className = `check-item ${passed ? 'passed' : 'failed'}`;

      const iconEl = document.createElement('span');
      iconEl.className = 'check-icon';
      iconEl.textContent = passed ? '✅' : '❌';
      iconEl.setAttribute('aria-hidden', 'true');

      const textEl = document.createElement('span');
      textEl.textContent = meta.label;

      item.append(iconEl, textEl);
      item.setAttribute('title', `${meta.label}: ${passed ? 'Passed' : 'Failed'}`);
      grid.appendChild(item);
    });
  }

  /** Update the suggestions list. */
  function updateSuggestions(suggestions) {
    const list = document.getElementById('suggestions-list');
    if (!list) return;
    list.innerHTML = '';

    suggestions.forEach(s => {
      const item = document.createElement('li');
      item.className = `suggestion-item${s.ok ? ' success' : ''}`;

      const bullet = document.createElement('span');
      bullet.className = 'suggestion-bullet';
      bullet.textContent = s.ok ? '✓' : '→';
      bullet.setAttribute('aria-hidden', 'true');

      const text = document.createElement('span');
      text.textContent = s.text;

      item.append(bullet, text);
      list.appendChild(item);
    });
  }

  /** Update statistics panel. */
  function updateStats(result) {
    const fields = {
      'stat-length':     result.length      || '—',
      'stat-entropy':    result.entropy     ? result.entropy.toFixed(1) + ' bits' : '—',
      'stat-crack-time': result.crackTime   || '—',
      'stat-char-pool':  result.charPool    || '—',
    };

    Object.entries(fields).forEach(([id, val]) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    });
  }

  /** Show/hide the reuse warning banner. */
  function showReuseWarning(show) {
    const el = document.getElementById('reuse-warning');
    if (el) el.classList.toggle('visible', show);
  }

  /** Update the slider gradient to reflect current value. */
  function updateSlider(slider) {
    const min = Number(slider.min);
    const max = Number(slider.max);
    const val = Number(slider.value);
    const pct = ((val - min) / (max - min)) * 100;
    slider.style.background =
      `linear-gradient(to right, var(--accent-primary) ${pct}%, var(--glass-border) ${pct}%)`;
  }

  /** Copy text to clipboard with feedback. */
  async function copyToClipboard(text, label = 'Text') {
    try {
      await navigator.clipboard.writeText(text);
      ToastManager.show(`${label} copied to clipboard!`, 'success');
    } catch {
      // Fallback for older browsers
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      ToastManager.show(`${label} copied!`, 'success');
    }
  }

  return {
    updateStrengthMeter,
    updateChecks,
    updateSuggestions,
    updateStats,
    showReuseWarning,
    updateSlider,
    copyToClipboard,
  };
})();

/* ════════════════════════════════════════════════════════════
   MODULE 8: APP — Bootstrap & Event Binding
   ════════════════════════════════════════════════════════════ */
const App = (() => {
  /* ── State ────────────────────────────────────────────── */
  let currentPassword  = '';
  let currentResult    = null;
  let analyzeDebounce  = null;
  let isVisible        = false;
  let reuseCheckTimer  = null;

  /* ── DOM Refs ─────────────────────────────────────────── */
  const $ = id => document.getElementById(id);

  /* ── Init ─────────────────────────────────────────────── */
  async function init() {
    ThemeManager.init();

    // Bind theme toggle
    $('theme-toggle-btn')?.addEventListener('click', ThemeManager.toggle);
    $('theme-icon')?.addEventListener('click', ThemeManager.toggle);

    // Bind password input
    bindPasswordInput();

    // Bind generator
    bindGenerator();

    // Bind history buttons
    $('btn-load-history')?.addEventListener('click', loadHistory);
    $('btn-clear-history')?.addEventListener('click', clearHistory);

    // Bind save button
    $('btn-save-hash')?.addEventListener('click', saveCurrentHash);

    // Bind reset
    $('btn-reset')?.addEventListener('click', resetAll);

    // DB ping (non-blocking)
    ServerAnalyzer.pingDB().catch(() => {});

    // Initial UI state
    resetAll();
  }

  /* ── Password Input Binding ───────────────────────────── */
  function bindPasswordInput() {
    const input    = $('password-input');
    const toggleBtn = $('btn-toggle-visibility');
    const copyBtn   = $('btn-copy-password');

    if (!input) return;

    input.addEventListener('input', () => {
      currentPassword = input.value;
      clearTimeout(analyzeDebounce);
      analyzeDebounce = setTimeout(() => runAnalysis(), 80);
    });

    input.addEventListener('keydown', e => {
      if (e.key === 'Escape') {
        resetAll();
      }
    });

    // Show/hide toggle
    toggleBtn?.addEventListener('click', () => {
      isVisible = !isVisible;
      input.type = isVisible ? 'text' : 'password';
      toggleBtn.textContent   = isVisible ? '🙈' : '👁️';
      toggleBtn.setAttribute('aria-label', isVisible ? 'Hide password' : 'Show password');
      ToastManager.show(isVisible ? 'Password visible' : 'Password hidden', 'info', 1500);
    });

    // Copy password
    copyBtn?.addEventListener('click', () => {
      if (currentPassword) {
        UIManager.copyToClipboard(currentPassword, 'Password');
      } else {
        ToastManager.show('Nothing to copy — enter a password first.', 'warning');
      }
    });
  }

  /* ── Run Analysis ─────────────────────────────────────── */
  function runAnalysis() {
    const result = PasswordAnalyzer.analyze(currentPassword);
    currentResult = result;

    UIManager.updateStrengthMeter(result);
    UIManager.updateChecks(result.checks);
    UIManager.updateSuggestions(result.suggestions);
    UIManager.updateStats(result);

    // Debounced reuse check (only if DB connected and pwd non-empty)
    if (currentPassword.length >= 6 && ServerAnalyzer.isConnected()) {
      clearTimeout(reuseCheckTimer);
      reuseCheckTimer = setTimeout(() => checkPasswordReuse(), 800);
    } else {
      UIManager.showReuseWarning(false);
    }
  }

  /* ── Reuse Check ──────────────────────────────────────── */
  async function checkPasswordReuse() {
    if (!currentPassword) return;
    try {
      const data = await ServerAnalyzer.checkReuse(currentPassword);
      UIManager.showReuseWarning(data.is_reused === true);
      if (data.is_reused) {
        ToastManager.show('This password was used before in this session!', 'warning', 4000);
      }
    } catch {
      // Silently ignore — DB might be offline
    }
  }

  /* ── Save Hash ────────────────────────────────────────── */
  async function saveCurrentHash() {
    const btn = $('btn-save-hash');

    if (!currentPassword) {
      ToastManager.show('Enter a password first.', 'warning');
      return;
    }

    if (!ServerAnalyzer.isConnected()) {
      ToastManager.show('Database is offline. Start XAMPP and import database.sql.', 'error', 5000);
      return;
    }

    if (!currentResult) return;

    try {
      btn?.classList.add('loading');
      const data = await ServerAnalyzer.saveHash(currentPassword, currentResult);
      if (data.success) {
        ToastManager.show('Password hash saved securely. Plaintext was never stored.', 'success', 4000);
        // Refresh history if table is visible
        const historyCard = $('history-card');
        if (historyCard && !historyCard.classList.contains('hidden')) {
          await HistoryManager.load();
        }
      } else {
        ToastManager.show(data.error || 'Save failed.', 'error');
      }
    } catch {
      ToastManager.show('Network error — could not reach server.', 'error');
    } finally {
      btn?.classList.remove('loading');
    }
  }

  /* ── Generator Binding ────────────────────────────────── */
  function bindGenerator() {
    const lenSlider   = $('gen-length-slider');
    const lenDisplay  = $('gen-length-display');
    const genBtn      = $('btn-generate');
    const copyGenBtn  = $('btn-copy-generated');
    const useBtn      = $('btn-use-generated');

    // Slider update
    lenSlider?.addEventListener('input', () => {
      if (lenDisplay) lenDisplay.textContent = lenSlider.value;
      UIManager.updateSlider(lenSlider);
    });

    // Generate
    genBtn?.addEventListener('click', generatePassword);

    // Copy generated
    copyGenBtn?.addEventListener('click', () => {
      const display = $('generated-password-text');
      if (display && display.dataset.password) {
        UIManager.copyToClipboard(display.dataset.password, 'Generated password');
      } else {
        ToastManager.show('Generate a password first.', 'warning');
      }
    });

    // Use generated password in analyzer
    useBtn?.addEventListener('click', () => {
      const display = $('generated-password-text');
      const input   = $('password-input');
      if (display?.dataset.password && input) {
        input.value     = display.dataset.password;
        currentPassword = display.dataset.password;
        input.focus();
        runAnalysis();
        ToastManager.show('Generated password loaded into analyzer!', 'success');
        // Scroll to analyzer
        $('analyzer-section')?.scrollIntoView({ behavior: 'smooth' });
      }
    });

    // Initialize slider display
    if (lenSlider && lenDisplay) {
      lenDisplay.textContent = lenSlider.value;
      UIManager.updateSlider(lenSlider);
    }
  }

  /** Generate and display a new password. */
  function generatePassword() {
    const opts = {
      length:        Number($('gen-length-slider')?.value  ?? 16),
      upper:         $('gen-upper')?.checked   ?? true,
      lower:         $('gen-lower')?.checked   ?? true,
      numbers:       $('gen-numbers')?.checked ?? true,
      symbols:       $('gen-symbols')?.checked ?? true,
      excludeSimilar:$('gen-no-similar')?.checked ?? false,
    };

    if (!opts.upper && !opts.lower && !opts.numbers && !opts.symbols) {
      ToastManager.show('Select at least one character type.', 'warning');
      return;
    }

    const pwd = PasswordGenerator.generate(opts);
    if (!pwd) {
      ToastManager.show('Generation failed. Check options.', 'error');
      return;
    }

    const display = $('generated-password-text');
    if (display) {
      display.textContent     = pwd;
      display.dataset.password = pwd;
      display.classList.remove('placeholder-text');
    }

    ToastManager.show('Secure password generated!', 'success', 2000);
  }

  /* ── History ──────────────────────────────────────────── */
  async function loadHistory() {
    const card = $('history-card');
    if (card) {
      card.classList.remove('hidden');
      card.scrollIntoView({ behavior: 'smooth' });
    }

    if (!ServerAnalyzer.isConnected()) {
      ToastManager.show('Database offline. Cannot load history.', 'warning', 4000);
      return;
    }

    await HistoryManager.load();
  }

  async function clearHistory() {
    if (!ServerAnalyzer.isConnected()) {
      ToastManager.show('Database offline. Cannot clear history.', 'warning');
      return;
    }
    await HistoryManager.clear();
  }

  /* ── Reset ────────────────────────────────────────────── */
  function resetAll() {
    const input = $('password-input');
    if (input) {
      input.value = '';
      input.type  = 'password';
    }
    currentPassword = '';
    currentResult   = null;
    isVisible       = false;

    const toggleBtn = $('btn-toggle-visibility');
    if (toggleBtn) toggleBtn.textContent = '👁️';

    // Reset progress bar
    const fill = $('progress-fill');
    if (fill) {
      fill.style.width = '0%';
      fill.className   = 'progress-fill';
    }

    // Reset label
    const labelEl = $('strength-label');
    if (labelEl) {
      labelEl.textContent = 'Waiting…';
      labelEl.style.color = 'var(--text-muted)';
    }

    const emojiEl = $('strength-emoji');
    if (emojiEl) emojiEl.textContent = '⬜';

    const scoreEl = $('strength-score');
    if (scoreEl) scoreEl.textContent = '—';

    // Clear checks
    const checksGrid = $('checks-grid');
    if (checksGrid) {
      checksGrid.querySelectorAll('.check-item').forEach(item => {
        item.className = 'check-item';
        const icon = item.querySelector('.check-icon');
        if (icon) icon.textContent = '⬜';
      });
    }

    // Clear suggestions
    const suggList = $('suggestions-list');
    if (suggList) {
      suggList.innerHTML = `<li class="suggestion-item"><span class="suggestion-bullet">→</span><span>Start typing a password to see suggestions.</span></li>`;
    }

    // Clear stats
    ['stat-length','stat-entropy','stat-crack-time','stat-char-pool'].forEach(id => {
      const el = $(id);
      if (el) el.textContent = '—';
    });

    UIManager.showReuseWarning(false);
    ToastManager.show('Analyzer reset.', 'info', 1500);
    input?.focus();
  }

  return { init };
})();

/* ════════════════════════════════════════════════════════════
   BOOTSTRAP
   ════════════════════════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {
  App.init();
});
