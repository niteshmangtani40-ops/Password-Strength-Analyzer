<?php
/**
 * checkReuse.php — Check if a Password Has Been Used Before
 *
 * POST /php/checkReuse.php
 * Body (JSON): { "password": "..." }
 *
 * Uses password_verify() to compare against all stored hashes
 * for the current session. Returns whether the password was
 * previously used, preventing password reuse.
 *
 * SECURITY:
 *   - Only compares against hashes, never stores plaintext
 *   - Session-scoped: only checks this session's history
 *   - Rate limited to prevent brute-force via this endpoint
 *   - Returns minimal information (boolean + message)
 *
 * Also provides a /history endpoint to retrieve past entries.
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

/* ── Extract action ─────────────────────────────────────────── */
$action = sanitizeInput($body['action'] ?? 'check') ?? 'check';

/* ── Session ID hash ────────────────────────────────────────── */
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
$sessionHash = anonymousHash(session_id());

try {
    $pdo = getDBConnection();

    /* ══════════════════════════════════════════════════════════
       ACTION: check — verify if password was previously used
       ══════════════════════════════════════════════════════════ */
    if ($action === 'check') {
        $password = $body['password'] ?? '';

        if (!is_string($password) || mb_strlen($password) === 0) {
            jsonResponse(['success' => false, 'error' => 'No password provided.'], 400);
        }

        if (mb_strlen($password) > PASSWORD_MAX_LENGTH) {
            jsonResponse(['success' => false, 'error' => 'Password too long.'], 400);
        }

        /* Fetch all hashes for this session */
        $stmt = $pdo->prepare(
            'SELECT password_hash FROM password_history
             WHERE session_id_hash = :sid
             ORDER BY created_at DESC
             LIMIT 50'
        );
        $stmt->execute([':sid' => $sessionHash]);
        $rows = $stmt->fetchAll(PDO::FETCH_COLUMN, 0);

        $isReused = false;
        foreach ($rows as $storedHash) {
            if (password_verify($password, $storedHash)) {
                $isReused = true;
                break;
            }
        }

        jsonResponse([
            'success'    => true,
            'is_reused'  => $isReused,
            'message'    => $isReused
                ? 'This password was used before in this session. Choose a different one.'
                : 'Password not found in recent history.',
            'checked_against' => count($rows) . ' recent entries',
        ]);
    }

    /* ══════════════════════════════════════════════════════════
       ACTION: history — return this session's password history
       (metadata only, no hashes exposed)
       ══════════════════════════════════════════════════════════ */
    if ($action === 'history') {
        $stmt = $pdo->prepare(
            'SELECT id, strength_score, strength_label, entropy, length, created_at
             FROM password_history
             WHERE session_id_hash = :sid
             ORDER BY created_at DESC
             LIMIT 20'
        );
        $stmt->execute([':sid' => $sessionHash]);
        $rows = $stmt->fetchAll();

        // Format timestamps
        foreach ($rows as &$row) {
            $row['created_at'] = date('M d, Y H:i:s', strtotime($row['created_at']));
            $row['entropy']    = round((float)$row['entropy'], 1);
        }
        unset($row);

        jsonResponse([
            'success' => true,
            'count'   => count($rows),
            'history' => $rows,
        ]);
    }

    /* ══════════════════════════════════════════════════════════
       ACTION: stats — global aggregate statistics
       ══════════════════════════════════════════════════════════ */
    if ($action === 'stats') {
        $stmt = $pdo->query(
            'SELECT
                COUNT(*)                                              AS total_analyzed,
                ROUND(AVG(strength_score), 1)                        AS avg_score,
                SUM(CASE WHEN strength_score < 20  THEN 1 ELSE 0 END) AS very_weak,
                SUM(CASE WHEN strength_score BETWEEN 20 AND 39 THEN 1 ELSE 0 END) AS weak,
                SUM(CASE WHEN strength_score BETWEEN 40 AND 59 THEN 1 ELSE 0 END) AS medium,
                SUM(CASE WHEN strength_score BETWEEN 60 AND 79 THEN 1 ELSE 0 END) AS strong,
                SUM(CASE WHEN strength_score >= 80 THEN 1 ELSE 0 END) AS very_strong
             FROM password_history'
        );
        $stats = $stmt->fetch();

        jsonResponse([
            'success' => true,
            'stats'   => $stats,
        ]);
    }

    /* ══════════════════════════════════════════════════════════
       ACTION: clear — delete this session's history
       ══════════════════════════════════════════════════════════ */
    if ($action === 'clear') {
        $stmt = $pdo->prepare(
            'DELETE FROM password_history WHERE session_id_hash = :sid'
        );
        $stmt->execute([':sid' => $sessionHash]);
        $deleted = $stmt->rowCount();

        jsonResponse([
            'success' => true,
            'message' => "Cleared {$deleted} history record(s).",
            'deleted' => $deleted,
        ]);
    }

    jsonResponse(['success' => false, 'error' => 'Unknown action.'], 400);

} catch (PDOException $e) {
    error_log('[REUSE_ERROR] ' . $e->getMessage());
    jsonResponse(['success' => false, 'error' => 'Database error. Please try again.'], 500);
}
