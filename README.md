# IntegriScan — URL/Data Integrity Checker (CNS Anti-Tampering Tool)

A professional cybersecurity-themed **Anti-Tampering & Integrity Checker** built for your CNS project.

---

## 🚀 How to Run in VS Code

### Option 1 — Live Server (Recommended)
1. Open the project folder in VS Code
2. Install the **Live Server** extension (by Ritwick Dey)
3. Right-click `index.html` → **"Open with Live Server"**
4. Opens at `http://127.0.0.1:5500`

### Option 2 — Direct Browser
1. Open the folder in VS Code
2. Right-click `index.html` → **"Reveal in File Explorer"**
3. Double-click `index.html` to open in browser

---

## 🔬 Features

### 1. URL Integrity Checker
- Protocol security (HTTP vs HTTPS)
- IP address vs named domain detection
- Suspicious TLD detection (.xyz, .tk, .ml, etc.)
- Homograph / punycode attack detection
- Path keyword analysis (login, verify, password, etc.)
- Open redirect parameter detection
- URL length analysis
- Subdomain depth analysis
- URL encoding attack detection
- SHA-256/SHA-1/SHA-512 URL fingerprinting
- Optional expected checksum comparison

### 2. Hash Verifier
- Compare two hash strings directly
- Compute hash from raw text
- Support for SHA-256, SHA-1, SHA-512, MD5
- Divergence position detection

### 3. Data Integrity (Anti-Tampering)
- Compare two versions of data payload
- Cryptographic hash comparison (SHA-256)
- Line-by-line diff with additions/deletions highlighted
- Size delta, word count, and line count analysis

---

## 📁 File Structure
```
integrity-checker/
├── index.html    ← Main page
├── style.css     ← Cyber-themed dark UI
├── app.js        ← All logic (hashing, URL analysis, diff)
└── README.md     ← This file
```

---

## 🔑 CNS Concepts Covered
- **Cryptographic Hash Functions** (SHA-1, SHA-256, SHA-512, MD5)
- **Data Integrity Verification**
- **Anti-Tampering Detection**
- **URL Security Analysis**
- **Homograph Attacks**
- **Open Redirect Vulnerabilities**
- **Transport Layer Security (HTTP vs HTTPS)**
