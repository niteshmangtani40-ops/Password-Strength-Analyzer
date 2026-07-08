-- ============================================================
-- Password Strength Analyzer - Database Schema
-- Compatible with MySQL 5.7+ / MariaDB 10.3+
-- Author: Password Strength Analyzer App
-- Date: 2026
-- ============================================================

-- Create and select database
CREATE DATABASE IF NOT EXISTS `password_analyzer`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `password_analyzer`;

-- ============================================================
-- Table: password_history
-- Stores hashed passwords (NEVER plaintext) with metadata
-- ============================================================
CREATE TABLE IF NOT EXISTS `password_history` (
    `id`              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `password_hash`   VARCHAR(255)     NOT NULL COMMENT 'bcrypt hash via PHP password_hash()',
    `strength_score`  TINYINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '0-100 strength score',
    `strength_label`  VARCHAR(20)      NOT NULL DEFAULT 'Very Weak' COMMENT 'Strength label',
    `entropy`         FLOAT            NOT NULL DEFAULT 0 COMMENT 'Entropy in bits',
    `length`          TINYINT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'Password length (not stored content)',
    `session_id_hash` VARCHAR(64)      NULL     COMMENT 'Hashed session ID for grouping',
    `ip_hash`         VARCHAR(64)      NULL     COMMENT 'Hashed IP for rate limiting',
    `created_at`      DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`      DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    -- Indexes for performance
    INDEX `idx_created_at`      (`created_at`),
    INDEX `idx_strength_score`  (`strength_score`),
    INDEX `idx_session_id_hash` (`session_id_hash`),
    INDEX `idx_ip_hash`         (`ip_hash`)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Stores hashed password history - NO plaintext passwords ever stored';

-- ============================================================
-- Table: analysis_stats
-- Aggregate statistics for dashboard
-- ============================================================
CREATE TABLE IF NOT EXISTS `analysis_stats` (
    `id`              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `stat_date`       DATE             NOT NULL,
    `total_analyzed`  INT UNSIGNED     NOT NULL DEFAULT 0,
    `avg_score`       FLOAT            NOT NULL DEFAULT 0,
    `very_weak_count` INT UNSIGNED     NOT NULL DEFAULT 0,
    `weak_count`      INT UNSIGNED     NOT NULL DEFAULT 0,
    `medium_count`    INT UNSIGNED     NOT NULL DEFAULT 0,
    `strong_count`    INT UNSIGNED     NOT NULL DEFAULT 0,
    `very_strong_count` INT UNSIGNED   NOT NULL DEFAULT 0,
    `created_at`      DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,

    UNIQUE KEY `uk_stat_date` (`stat_date`)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Daily aggregate statistics';

-- ============================================================
-- Table: common_passwords
-- List of top common/breached passwords to check against
-- ============================================================
CREATE TABLE IF NOT EXISTS `common_passwords` (
    `id`       INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `password` VARCHAR(128) NOT NULL,
    INDEX `idx_password` (`password`)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Common/breached passwords list for detection';

-- ============================================================
-- Seed: Insert common passwords
-- ============================================================
INSERT IGNORE INTO `common_passwords` (`password`) VALUES
('password'), ('123456'), ('password123'), ('admin'), ('letmein'),
('qwerty'), ('monkey'), ('1234567890'), ('dragon'), ('master'),
('123456789'), ('pass'), ('test'), ('love'), ('hello'),
('welcome'), ('shadow'), ('sunshine'), ('princess'), ('admin123'),
('superman'), ('batman'), ('football'), ('iloveyou'), ('trustno1'),
('starwars'), ('abc123'), ('pass123'), ('login'), ('default'),
('2023'), ('2024'), ('2025'), ('2026'), ('password1'),
('qwerty123'), ('123123'), ('111111'), ('654321'), ('000000'),
('root'), ('toor'), ('test123'), ('guest'), ('user'),
('admin1234'), ('password12'), ('mypassword'), ('changeme'), ('secret'),
('hunter2'), ('1q2w3e4r'), ('zxcvbnm'), ('asdfgh'), ('qazwsx'),
('newpassword'), ('temporary'), ('temp123'), ('pass@123'), ('Password1');

-- ============================================================
-- View: recent_history
-- Shows last 50 password analyses (no sensitive data exposed)
-- ============================================================
CREATE OR REPLACE VIEW `recent_history` AS
SELECT
    `id`,
    `strength_score`,
    `strength_label`,
    `entropy`,
    `length`,
    `created_at`
FROM `password_history`
ORDER BY `created_at` DESC
LIMIT 50;



-- ============================================================
-- Final confirmation
-- ============================================================
SELECT 'Database setup complete!' AS message;
SELECT TABLE_NAME, TABLE_COMMENT FROM information_schema.TABLES
WHERE TABLE_SCHEMA = 'password_analyzer'
ORDER BY TABLE_NAME;
