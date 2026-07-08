<?php
/**
 * analyze.php — Password Strength Analysis Endpoint
 *
 * POST /php/analyze.php
 * Body (JSON): { "password": "..." }
 *
 * Returns detailed strength metrics as JSON.
 * All analysis is done server-side for reliability.
 *
 * Security:
 *   - Input sanitization
 *   - Rate limiting
 *   - No password stored here (only hashes in savePassword.php)
 *   - XSS-safe JSON output
 */

declare(strict_types=1);
require_once __DIR__ . '/config.php';

setSecurityHeaders();

/* ── Accept POST only ───────────────────────────────────────── */
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    jsonResponse(['success' => false, 'error' => 'Method not allowed.'], 405);
}

/* ── Rate limiting ──────────────────────────────────────────── */
if (!checkRateLimit()) {
    jsonResponse(['success' => false, 'error' => 'Too many requests. Please slow down.'], 429);
}

/* ── Parse JSON body ────────────────────────────────────────── */
$raw = file_get_contents('php://input');
$body = json_decode($raw, true);

if (json_last_error() !== JSON_ERROR_NONE || !isset($body['password'])) {
    jsonResponse(['success' => false, 'error' => 'Invalid request format.'], 400);
}

$password = $body['password'];   // Do NOT sanitize — we need raw chars for analysis

/* ── Validate length ────────────────────────────────────────── */
if (!is_string($password)) {
    jsonResponse(['success' => false, 'error' => 'Invalid input type.'], 400);
}

$length = mb_strlen($password);

if ($length > PASSWORD_MAX_LENGTH) {
    jsonResponse(['success' => false, 'error' => 'Password too long.'], 400);
}

/* ── Empty password ─────────────────────────────────────────── */
if ($length === 0) {
    jsonResponse([
        'success'        => true,
        'score'          => 0,
        'label'          => 'Empty',
        'entropy'        => 0.0,
        'crack_time'     => 'Instant',
        'length'         => 0,
        'checks'         => getDefaultChecks(),
        'suggestions'    => [],
        'char_pool_size' => 0,
    ]);
}

/* ════════════════════════════════════════════════════════════
   ANALYSIS FUNCTIONS
   ════════════════════════════════════════════════════════════ */

/**
 * Returns the default (all-false) checks array.
 */
function getDefaultChecks(): array
{
    return [
        'hasMinLength'       => false,
        'hasUppercase'       => false,
        'hasLowercase'       => false,
        'hasNumbers'         => false,
        'hasSpecial'         => false,
        'noRepeated'         => false,
        'noSequential'       => false,
        'notCommon'          => false,
        'noDictionaryWord'   => false,
    ];
}

/**
 * Check for sequential character patterns (e.g., 1234, abcd, ABCD).
 */
function hasSequentialChars(string $pwd): bool
{
    $len = strlen($pwd);
    for ($i = 0; $i < $len - 2; $i++) {
        $a = ord($pwd[$i]);
        $b = ord($pwd[$i + 1]);
        $c = ord($pwd[$i + 2]);
        // Ascending or descending sequence of 3+
        if (($b === $a + 1 && $c === $b + 1) || ($b === $a - 1 && $c === $b - 1)) {
            return true;
        }
    }
    return false;
}

/**
 * Check for repeated character patterns (e.g., aaa, 111).
 */
function hasRepeatedChars(string $pwd): bool
{
    return (bool) preg_match('/(.)\1{2,}/', $pwd);
}

/**
 * Check if password is a common/dictionary word.
 */
function isCommonPassword(string $pwd): bool
{
    $lower = strtolower($pwd);
    return in_array($lower, COMMON_PASSWORDS, true);
}

/**
 * Check if the password contains a common dictionary word (min 4 chars).
 */
function containsDictionaryWord(string $pwd): bool
{
    $commonWords = [
        'pass', 'word', 'love', 'hate', 'life', 'time', 'home', 'work',
        'name', 'game', 'play', 'test', 'user', 'admin', 'root', 'host',
        'mail', 'news', 'help', 'info', 'data', 'code', 'dark', 'light',
        'blue', 'black', 'white', 'green', 'fire', 'star', 'moon', 'sun',
    ];
    $lower = strtolower($pwd);
    foreach ($commonWords as $word) {
        if (strpos($lower, $word) !== false) {
            return true;
        }
    }
    return false;
}

/**
 * Calculate character pool size for entropy computation.
 */
function getCharPoolSize(string $pwd): int
{
    $pool = 0;
    if (preg_match('/[a-z]/', $pwd)) $pool += 26;
    if (preg_match('/[A-Z]/', $pwd)) $pool += 26;
    if (preg_match('/[0-9]/', $pwd)) $pool += 10;
    if (preg_match('/[^a-zA-Z0-9]/', $pwd)) $pool += 32; // ~32 common special chars
    return $pool;
}

/**
 * Calculate password entropy in bits.
 * Formula: entropy = length × log2(poolSize)
 */
function calculateEntropy(string $pwd): float
{
    $pool = getCharPoolSize($pwd);
    if ($pool === 0) return 0.0;
    return round(mb_strlen($pwd) * log($pool, 2), 2);
}

/**
 * Estimate time to crack using brute force at 10 billion guesses/sec.
 */
function estimateCrackTime(float $entropy): string
{
    // 10^10 guesses per second (modern GPU cluster)
    $guessesPerSec = 1e10;
    $combinations  = pow(2, $entropy);
    $seconds       = $combinations / $guessesPerSec / 2; // avg half the keyspace

    if ($seconds < 1)          return 'Less than a second';
    if ($seconds < 60)         return round($seconds) . ' seconds';
    if ($seconds < 3600)       return round($seconds / 60) . ' minutes';
    if ($seconds < 86400)      return round($seconds / 3600, 1) . ' hours';
    if ($seconds < 2592000)    return round($seconds / 86400) . ' days';
    if ($seconds < 31536000)   return round($seconds / 2592000) . ' months';
    if ($seconds < 3153600000) return round($seconds / 31536000) . ' years';
    return 'Centuries';
}

/**
 * Calculate strength score (0–100) from checks and entropy.
 */
function calculateScore(array $checks, float $entropy, int $length): int
{
    $score = 0;

    // Checks-based scoring (max 60 points)
    if ($checks['hasMinLength'])     $score += 10;
    if ($checks['hasUppercase'])     $score += 8;
    if ($checks['hasLowercase'])     $score += 8;
    if ($checks['hasNumbers'])       $score += 8;
    if ($checks['hasSpecial'])       $score += 12;
    if ($checks['noRepeated'])       $score += 5;
    if ($checks['noSequential'])     $score += 5;
    if ($checks['notCommon'])        $score += 2;
    if ($checks['noDictionaryWord']) $score += 2;

    // Length bonus (max 20 points)
    if ($length >= 12) $score += 5;
    if ($length >= 16) $score += 5;
    if ($length >= 20) $score += 5;
    if ($length >= 24) $score += 5;

    // Entropy bonus (max 20 points)
    if ($entropy >= 40)  $score += 5;
    if ($entropy >= 60)  $score += 5;
    if ($entropy >= 80)  $score += 5;
    if ($entropy >= 100) $score += 5;

    // Deductions
    if (!$checks['notCommon'])        $score -= 15;
    if (!$checks['noRepeated'])       $score -= 5;
    if (!$checks['noSequential'])     $score -= 5;
    if (!$checks['noDictionaryWord']) $score -= 3;

    return max(0, min(100, $score));
}

/**
 * Map score to a label.
 */
function scoreToLabel(int $score): string
{
    if ($score < 20) return 'Very Weak';
    if ($score < 40) return 'Weak';
    if ($score < 60) return 'Medium';
    if ($score < 80) return 'Strong';
    return 'Very Strong';
}

/**
 * Generate improvement suggestions.
 */
function getSuggestions(array $checks, int $length): array
{
    $suggestions = [];

    if ($length === 0)                   $suggestions[] = 'Enter a password to begin analysis.';
    if ($length > 0 && $length < 8)     $suggestions[] = 'Password is too short — use at least 8 characters.';
    if (!$checks['hasUppercase'])        $suggestions[] = 'Add at least one uppercase letter (A–Z).';
    if (!$checks['hasLowercase'])        $suggestions[] = 'Add at least one lowercase letter (a–z).';
    if (!$checks['hasNumbers'])          $suggestions[] = 'Include at least one number (0–9).';
    if (!$checks['hasSpecial'])          $suggestions[] = 'Add special symbols like !, @, #, $, %, ^, &, *.';
    if ($length < 12)                    $suggestions[] = 'Aim for 12+ characters for better security.';
    if (!$checks['noRepeated'])          $suggestions[] = 'Avoid repeating characters (e.g., aaa, 111).';
    if (!$checks['noSequential'])        $suggestions[] = 'Avoid sequential patterns (e.g., 1234, abcd).';
    if (!$checks['notCommon'])           $suggestions[] = 'This is a very common password — choose something unique.';
    if (!$checks['noDictionaryWord'])    $suggestions[] = 'Avoid dictionary words; use a passphrase or random mix.';
    if (empty($suggestions))             $suggestions[] = 'Excellent password! Keep it safe and never share it.';

    return $suggestions;
}

/* ════════════════════════════════════════════════════════════
   RUN ANALYSIS
   ════════════════════════════════════════════════════════════ */

$checks = [
    'hasMinLength'       => $length >= PASSWORD_MIN_LENGTH,
    'hasUppercase'       => (bool) preg_match('/[A-Z]/', $password),
    'hasLowercase'       => (bool) preg_match('/[a-z]/', $password),
    'hasNumbers'         => (bool) preg_match('/[0-9]/', $password),
    'hasSpecial'         => (bool) preg_match('/[^a-zA-Z0-9]/', $password),
    'noRepeated'         => !hasRepeatedChars($password),
    'noSequential'       => !hasSequentialChars($password),
    'notCommon'          => !isCommonPassword($password),
    'noDictionaryWord'   => !containsDictionaryWord($password),
];

$entropy     = calculateEntropy($password);
$score       = calculateScore($checks, $entropy, $length);
$label       = scoreToLabel($score);
$crackTime   = estimateCrackTime($entropy);
$charPool    = getCharPoolSize($password);
$suggestions = getSuggestions($checks, $length);

/* ── Respond ─────────────────────────────────────────────────── */
jsonResponse([
    'success'        => true,
    'score'          => $score,
    'label'          => $label,
    'entropy'        => $entropy,
    'crack_time'     => $crackTime,
    'length'         => $length,
    'char_pool_size' => $charPool,
    'checks'         => $checks,
    'suggestions'    => $suggestions,
]);
