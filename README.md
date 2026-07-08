# 🔐 Password Strength Analyzer

> A professional, full-stack cybersecurity tool for analyzing password strength, generating secure passwords, and tracking password history — built with **HTML5**, **CSS3**, **JavaScript**, **PHP**, and **MySQL**.

---

## 📸 Screenshots

| Dark Mode | Light Mode |
|-----------|------------|
| Glassmorphism dark UI with strength meter and animated progress | Clean light mode with same powerful analysis |

---

## ✨ Features

### 🔍 Real-Time Password Analysis
- **9 Security Checks**: Length, uppercase, lowercase, numbers, special characters, repeated chars, sequential patterns, common passwords, dictionary words
- **Animated Strength Meter**: Color-coded progress bar (Red → Orange → Yellow → Green → Dark Green)
- **Score 0–100**: Quantified strength score
- **Labels**: Very Weak, Weak, Medium, Strong, Very Strong

### 📊 Password Statistics
- **Entropy**: Calculated in bits using `log₂(pool size × length)`
- **Estimated Crack Time**: Based on 10 billion guesses/sec (GPU cluster)
- **Character Count** & **Pool Size**

### 💡 Live Suggestions
- Add uppercase/lowercase/numbers/symbols
- Avoid repeated or sequential characters
- Avoid common/dictionary passwords
- Minimum length recommendations

### ⚡ Password Generator
- Length slider: **8–32 characters**
- Options: Uppercase, Lowercase, Numbers, Symbols
- Exclude similar characters (il1Lo0O)
- **Cryptographically secure** using `crypto.getRandomValues()`
- Fisher-Yates shuffle to prevent bias
- One-click copy & "Use in Analyzer"

### 💾 Password History (Database)
- Stores **bcrypt hashes only** — NEVER plaintext
- Uses PHP `password_hash()` with `PASSWORD_DEFAULT`
- Checks reuse with `password_verify()` across session
- Auto-clears records older than 30 days (GDPR-friendly)
- Shows: strength label, score, entropy, length, timestamp

### 🛡️ Security
- **SQL Injection** prevention via PDO prepared statements
- **XSS** protection — all output uses `textContent`, not `innerHTML`
- **Input validation** on both client and server
- **Rate limiting** (100 req/min per session)
- **CORS** restricted to same origin
- **IP & session anonymization** via SHA-256 hashing

### 🎨 UI/UX
- Glassmorphism design system
- Dark/Light mode toggle with localStorage persistence
- Animated floating orbs background
- Smooth CSS animations & micro-interactions
- Responsive: mobile-first, works on 320px–4K
- Toast notifications
- Full keyboard accessibility
- ARIA attributes and semantic HTML

---

## 🗂️ Project Structure

```
Password-Strength-Analyzer/
│
├── index.html          # Main UI (all sections)
├── style.css           # Glassmorphism CSS design system
├── script.js           # Modular JavaScript (7 modules)
│
├── php/
│   ├── config.php      # DB connection, constants, helpers
│   ├── analyze.php     # Password strength analysis endpoint
│   ├── savePassword.php# Hash & save to DB endpoint
│   └── checkReuse.php  # Reuse check, history, stats, clear
│
├── database.sql        # MySQL schema + seed data
└── README.md           # This file
```

---

## 🚀 XAMPP Setup Guide

### Prerequisites
- [XAMPP](https://www.apachefriends.org/index.html) (Apache + MySQL + PHP 7.4+)
- Web browser (Chrome, Firefox, Edge)

### Step 1: Install XAMPP

1. Download XAMPP from [apachefriends.org](https://www.apachefriends.org/)
2. Run the installer (default settings are fine)
3. Install to `C:\xampp\` (Windows) or `/opt/lampp/` (Linux)

### Step 2: Start XAMPP Services

1. Open **XAMPP Control Panel**
2. Click **Start** next to **Apache**
3. Click **Start** next to **MySQL**
4. Both status lights should turn green ✅

### Step 3: Copy Project Files

```
Copy the Password-Strength-Analyzer/ folder to:
  Windows: C:\xampp\htdocs\Password-Strength-Analyzer\
  Linux:   /opt/lampp/htdocs/Password-Strength-Analyzer/
  macOS:   /Applications/XAMPP/htdocs/Password-Strength-Analyzer/
```

### Step 4: Create the Database

**Option A — phpMyAdmin (Recommended)**
1. Open browser → `http://localhost/phpmyadmin`
2. Click **Import** tab
3. Click **Choose File** → select `database.sql`
4. Click **Go** / **Import**

**Option B — MySQL CLI**
```bash
cd C:\xampp\mysql\bin
mysql -u root -p < "C:\xampp\htdocs\Password-Strength-Analyzer\database.sql"
```

### Step 5: Configure Database (if needed)

Edit `php/config.php` if your MySQL credentials differ:
```php
define('DB_HOST', '127.0.0.1');   // MySQL host
define('DB_PORT', '3306');         // MySQL port
define('DB_NAME', 'password_analyzer'); // Database name
define('DB_USER', 'root');         // Username (default: root)
define('DB_PASS', '');             // Password (default: empty in XAMPP)
```

### Step 6: Open the Application

Navigate to: **`http://localhost/Password-Strength-Analyzer/`**

---

## 🗄️ Database Schema

### Tables

| Table | Purpose |
|-------|---------|
| `password_history` | Stores bcrypt hashes with metadata |
| `analysis_stats` | Daily aggregate statistics |
| `common_passwords` | List of 60+ common/breached passwords |

### `password_history` Columns

| Column | Type | Description |
|--------|------|-------------|
| `id` | INT UNSIGNED | Auto-increment primary key |
| `password_hash` | VARCHAR(255) | bcrypt hash (never plaintext!) |
| `strength_score` | TINYINT | 0–100 score |
| `strength_label` | VARCHAR(20) | Very Weak / Weak / Medium / Strong / Very Strong |
| `entropy` | FLOAT | Entropy in bits |
| `length` | TINYINT | Password character count |
| `session_id_hash` | VARCHAR(64) | SHA-256 of session ID (anonymous) |
| `ip_hash` | VARCHAR(64) | SHA-256 of IP (anonymous) |
| `created_at` | DATETIME | Timestamp |

---

## 🧩 JavaScript Modules

| Module | Responsibility |
|--------|---------------|
| `ThemeManager` | Dark/light toggle, localStorage persistence |
| `ToastManager` | Toast notification display & dismissal |
| `PasswordAnalyzer` | Client-side real-time strength analysis |
| `PasswordGenerator` | Cryptographically secure password generation |
| `ServerAnalyzer` | PHP API fetch calls (analyze, save, history) |
| `HistoryManager` | History table rendering and management |
| `UIManager` | DOM updates, clipboard, slider helpers |
| `App` | Bootstrap, event binding, state management |

---

## 🔒 PHP Endpoints

### `POST /php/analyze.php`
Analyzes password strength server-side.

**Request:**
```json
{ "password": "MyP@ssw0rd!" }
```
**Response:**
```json
{
  "success": true,
  "score": 78,
  "label": "Strong",
  "entropy": 65.5,
  "crack_time": "Centuries",
  "length": 11,
  "char_pool_size": 94,
  "checks": { "hasMinLength": true, ... },
  "suggestions": ["Aim for 12+ characters."]
}
```

### `POST /php/savePassword.php`
Hashes and saves password record.

**Request:**
```json
{ "password": "MyP@ssw0rd!", "score": 78, "label": "Strong", "entropy": 65.5 }
```
**Response:**
```json
{ "success": true, "record_id": 42, "note": "Only a bcrypt hash was stored." }
```

### `POST /php/checkReuse.php`
Multiple actions: `check` | `history` | `stats` | `clear`

**Check reuse:**
```json
{ "action": "check", "password": "MyP@ssw0rd!" }
```
**Fetch history:**
```json
{ "action": "history" }
```

---

## ⚡ Entropy Formula

```
Entropy (bits) = log₂(pool_size) × password_length

Pool sizes:
  Lowercase only:          26
  + Uppercase:             52
  + Numbers:               62
  + Special characters:    94

Example: 16-char password with all types:
  log₂(94) × 16 ≈ 104.8 bits → "Centuries" to crack
```

---

## 🧪 Testing Checklist

- [ ] Open `http://localhost/Password-Strength-Analyzer/`
- [ ] DB status shows "DB Connected" (green dot)
- [ ] Type `password` → score is Very Weak
- [ ] Type `Tr0ub4dor&3` → score is Strong+
- [ ] Toggle visibility shows/hides password
- [ ] Generate password → options work correctly
- [ ] "Use in Analyzer" → loads generated password
- [ ] "Save Hash" → saves to database (check phpMyAdmin)
- [ ] "Refresh" history → shows saved records
- [ ] Save same password twice → reuse warning appears
- [ ] Dark/Light mode toggle persists on refresh
- [ ] Test on mobile (Chrome DevTools responsive mode)
- [ ] "Reset" clears all state

---

## 🏗️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | HTML5, CSS3 (custom properties, grid, animations) |
| JavaScript | ES2020+ (modules, async/await, crypto API) |
| Backend | PHP 7.4+ (PDO, password_hash, prepared statements) |
| Database | MySQL 5.7+ / MariaDB 10.3+ |
| Server | Apache via XAMPP |
| Fonts | Google Fonts (Inter, JetBrains Mono) |

---

## 🔐 Security Notes

1. **Never enter production passwords** into any web analyzer
2. Bcrypt hashes stored are **computationally irreversible**
3. All IP addresses and session IDs are **anonymized** before storage
4. **Rate limiting** prevents automated brute-force attacks
5. **Prepared statements** prevent SQL injection in all queries
6. **CSP headers** prevent XSS attacks
7. Database auto-cleans records older than 30 days

---

## 📋 Project Report

### Objective
Build a full-stack cybersecurity tool demonstrating:
- Real-time client-side password analysis
- Server-side PHP validation and hashing
- MySQL database design with security best practices
- Modern responsive UI/UX with glassmorphism design

### Algorithms Used
- **Entropy Calculation**: Shannon entropy via log₂(pool_size) × length
- **Crack Time Estimation**: Combinatorial analysis at 10¹⁰ guesses/sec
- **Password Scoring**: Weighted multi-factor scoring (0–100)
- **Password Generation**: Rejection sampling + Fisher-Yates shuffle via Web Crypto API
- **Hash Storage**: bcrypt (cost=12) via PHP PASSWORD_DEFAULT

### Security Implementation
- PDO prepared statements (SQL injection prevention)
- bcrypt hashing (never stores plaintext)
- password_verify() for reuse detection
- SHA-256 anonymization of IP and session data
- Rate limiting per session

---

## 👤 Author

**Password Strength Analyzer** — Internship Submission Project

> Built to demonstrate full-stack web development competency with a focus on cybersecurity best practices, modern UI design, and production-quality code.

---

*⚠️ Disclaimer: This tool is for educational purposes. Never enter real passwords into any online or local analyzer you didn't build yourself.*
