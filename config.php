<?php
/**
 * config.php — Database configuration & shared utilities
 *
 * Password Strength Analyzer
 * Provides a PDO connection, security constants, and helper functions
 * used across all PHP endpoints.
 *
 * SECURITY NOTE: Never expose this file publicly.
 * Place it outside the webroot in production.
 */

declare(strict_types=1);

/* ─────────────────────────────────────────────
   1. ENVIRONMENT DETECTION
   ───────────────────────────────────────────── */
define('APP_ENV', getenv('APP_ENV') ?: 'development');
define('APP_DEBUG', APP_ENV === 'development');

/* ─────────────────────────────────────────────
   2. DATABASE CREDENTIALS
   ───────────────────────────────────────────── */
define('DB_HOST',    getenv('DB_HOST')    ?: '127.0.0.1');
define('DB_PORT',    getenv('DB_PORT')    ?: '3306');
define('DB_NAME',    getenv('DB_NAME')    ?: 'password_analyzer');
define('DB_USER',    getenv('DB_USER')    ?: 'root');      // Change in production
define('DB_PASS',    getenv('DB_PASS')    ?: '');          // Change in production
define('DB_CHARSET', 'utf8mb4');

/* ─────────────────────────────────────────────
   3. APPLICATION CONSTANTS
   ───────────────────────────────────────────── */
define('MAX_HISTORY_PER_SESSION', 50);   // Max records stored per session
define('HISTORY_RETENTION_DAYS',  30);   // Days before old records are cleaned
define('RATE_LIMIT_REQUESTS',     100);  // Max requests per minute per IP
define('PASSWORD_MIN_LENGTH',     8);
define('PASSWORD_MAX_LENGTH',     128);

/* Top common passwords checked server-side (also stored in DB) */
define('COMMON_PASSWORDS', [
    'password','123456','password123','admin','letmein','qwerty',
    'monkey','1234567890','dragon','master','123456789','pass',
    'test','love','hello','welcome','shadow','sunshine','princess',
    'admin123','superman','batman','football','iloveyou','trustno1',
    'starwars','abc123','pass123','login','default','root','toor',
    'guest','user','changeme','secret','hunter2','1q2w3e4r',
    'qwerty123','123123','111111','654321','000000',
]);

/* ─────────────────────────────────────────────
   4. PDO CONNECTION (Singleton Pattern)
   ───────────────────────────────────────────── */
function getDBConnection(): PDO
{
    static $pdo = null;

    if ($pdo !== null) {
        return $pdo;
    }

    $dsn = sprintf(
        'mysql:host=%s;port=%s;dbname=%s;charset=%s',
        DB_HOST, DB_PORT, DB_NAME, DB_CHARSET
    );

    $options = [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,        // Use real prepared statements
        PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
    ];

    try {
        $pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
    } catch (PDOException $e) {
        // Log error securely — never expose DB credentials in output
        error_log('[DB_ERROR] ' . $e->getMessage());
        http_response_code(500);
        die(json_encode([
            'success' => false,
            'error'   => 'Database connection failed. Please try again later.',
        ]));
    }

    return $pdo;
}

/* ─────────────────────────────────────────────
   5. SECURITY HELPERS
   ───────────────────────────────────────────── */

/**
 * Sanitize and validate a string input.
 * Returns null if the value is empty or exceeds max length.
 */
function sanitizeInput(string $value, int $maxLen = 128): ?string
{
    $value = trim($value);
    if ($value === '' || mb_strlen($value) > $maxLen) {
        return null;
    }
    // Strip null bytes and control characters
    $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $value);
    return $value;
}

/**
 * Send a JSON response and exit.
 *
 * @param array $data     Response payload
 * @param int   $httpCode HTTP status code
 */
function jsonResponse(array $data, int $httpCode = 200): void
{
    http_response_code($httpCode);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('X-XSS-Protection: 1; mode=block');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit();
}

/**
 * Hash a value (IP or session ID) for anonymous storage.
 */
function anonymousHash(string $value): string
{
    return hash('sha256', $value . 'psa_salt_2026');
}

/**
 * Simple rate limiter using session-based counters.
 * Returns true if the request is allowed, false if rate-limited.
 */
function checkRateLimit(): bool
{
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }

    $now    = time();
    $window = 60; // 1-minute window

    if (!isset($_SESSION['rate_limit'])) {
        $_SESSION['rate_limit'] = ['count' => 0, 'start' => $now];
    }

    $rl = &$_SESSION['rate_limit'];

    // Reset window
    if (($now - $rl['start']) > $window) {
        $rl = ['count' => 0, 'start' => $now];
    }

    $rl['count']++;

    return $rl['count'] <= RATE_LIMIT_REQUESTS;
}

/* ─────────────────────────────────────────────
   6. CORS & SECURITY HEADERS (call on every endpoint)
   ───────────────────────────────────────────── */
function setSecurityHeaders(): void
{
    // Allow same-origin AJAX only
    $allowedOrigin = isset($_SERVER['HTTP_HOST'])
        ? 'http://' . $_SERVER['HTTP_HOST']
        : 'http://localhost';

    header('Access-Control-Allow-Origin: ' . $allowedOrigin);
    header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, X-Requested-With');
    header('Content-Security-Policy: default-src \'self\'');
    header('Referrer-Policy: no-referrer');

    // Handle pre-flight OPTIONS
    if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
        http_response_code(204);
        exit();
    }
}
