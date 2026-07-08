<?php
/**
 * savePassword.php — Save Password Hash to Database
 *
 * POST /php/savePassword.php
 * Body (JSON): { "password": "...", "score": 72, "label": "Strong", "entropy": 64.5 }
 *
 * SECURITY GUARANTEES:
 *   - Plaintext password is NEVER stored
 *   - Uses PHP password_hash() with PASSWORD_DEFAULT (bcrypt)
 *   - Hash is stored only — not the original password
 *   - IP and session are anonymized before storage
 *   - SQL injection protection via PDO prepared statements
 *   - Rate limiting enforced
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
    jsonResponse(['success' => false, 'error' => 'Too many requests.'], 429);
}

/* ── Parse request body ─────────────────────────────────────── */
$raw  = file_get_contents('php://input');
$body = json_decode($raw, true);

if (json_last_error() !== JSON_ERROR_NONE) {
    jsonResponse(['success' => false, 'error' => 'Invalid JSON.'], 400);
}

/* ── Extract & validate fields ──────────────────────────────── */
$password = $body['password'] ?? '';
$score    = isset($body['score'])   ? (int)   $body['score']   : 0;
$label    = isset($body['label'])   ? (string) $body['label']  : 'Unknown';
$entropy  = isset($body['entropy']) ? (float)  $body['entropy']: 0.0;
$pwLength = isset($body['length'])  ? (int)    $body['length'] : 0;

if (!is_string($password) || mb_strlen($password) === 0) {
    jsonResponse(['success' => false, 'error' => 'No password provided.'], 400);
}

if (mb_strlen($password) > PASSWORD_MAX_LENGTH) {
    jsonResponse(['success' => false, 'error' => 'Password exceeds maximum length.'], 400);
}

/* Clamp score and validate label */
$score   = max(0, min(100, $score));
$entropy = max(0.0, $entropy);
$pwLength = mb_strlen($password); // Always derive length server-side

$allowedLabels = ['Very Weak', 'Weak', 'Medium', 'Strong', 'Very Strong', 'Empty', 'Unknown'];
if (!in_array($label, $allowedLabels, true)) {
    $label = 'Unknown';
}

/* ── Hash the password (bcrypt, cost 12) ────────────────────── */
$hash = password_hash($password, PASSWORD_DEFAULT, ['cost' => 12]);

if ($hash === false) {
    jsonResponse(['success' => false, 'error' => 'Hashing failed.'], 500);
}

/* ── Anonymize session & IP ─────────────────────────────────── */
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
$sessionHash = anonymousHash(session_id());
$ipRaw       = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
$ipHash      = anonymousHash($ipRaw);

/* ── Check session record count (limit per session) ─────────── */
try {
    $pdo = getDBConnection();

    $stmtCount = $pdo->prepare(
        'SELECT COUNT(*) FROM password_history WHERE session_id_hash = :sid'
    );
    $stmtCount->execute([':sid' => $sessionHash]);
    $count = (int) $stmtCount->fetchColumn();

    if ($count >= MAX_HISTORY_PER_SESSION) {
        // Delete oldest record for this session to make room
        $stmtDel = $pdo->prepare(
            'DELETE FROM password_history WHERE session_id_hash = :sid
             ORDER BY created_at ASC LIMIT 1'
        );
        $stmtDel->execute([':sid' => $sessionHash]);
    }

    /* ── Insert new record ──────────────────────────────────── */
    $stmt = $pdo->prepare(
        'INSERT INTO password_history
            (password_hash, strength_score, strength_label, entropy, length, session_id_hash, ip_hash)
         VALUES
            (:hash, :score, :label, :entropy, :length, :sid, :ip)'
    );

    $stmt->execute([
        ':hash'    => $hash,
        ':score'   => $score,
        ':label'   => $label,
        ':entropy' => $entropy,
        ':length'  => $pwLength,
        ':sid'     => $sessionHash,
        ':ip'      => $ipHash,
    ]);

    $newId = (int) $pdo->lastInsertId();

    jsonResponse([
        'success'   => true,
        'message'   => 'Password hash saved successfully.',
        'record_id' => $newId,
        'note'      => 'Only a bcrypt hash was stored — your actual password is never saved.',
    ]);

} catch (PDOException $e) {
    error_log('[SAVE_ERROR] ' . $e->getMessage());
    jsonResponse(['success' => false, 'error' => 'Database error. Please try again.'], 500);
}
