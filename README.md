# Lightweight Automated Vulnerability Scanner

A Python command-line utility designed to audit basic network and web application security configurations on target hosts. Built to demonstrate network programming, API interaction, and security assessment concepts.

## Features
- **Network Port Scanner:** Scans common communication ports (`21`, `22`, `80`, `443`, `8080`) to discover open attack vectors.
- **HTTP Header Analyzer:** Evaluates target websites for missing critical security headers (`CSP`, `X-Frame-Options`, `HSTS`).
- **Configuration Auditor:** Flags exposed critical structural folders (like `.git/` directories).
- **Automated Reporting:** Generates a structured Markdown vulnerability report upon completion.

## Skills Demonstrated
- Network Socket Programming in Python
- Web exploitation fundamentals (OWASP Top 10 Security Misconfigurations)
- Data parsing and file automation

## Installation & Setup
1. Clone the project:
   ```bash
   git clone [https://github.com/YOUR_USERNAME/security-scanner.git](https://github.com/YOUR_USERNAME/security-scanner.git)
   cd security-scanner
