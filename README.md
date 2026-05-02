# Lab 12: API Security Testing Lab

A Python-based automated API security testing tool covering all 10 OWASP API Security Top 10 (2023) categories against deliberately vulnerable APIs. Runs in demo mode against `sample_api_responses.json` or in live mode against a real target. Generates an 8-page PDF report with vulnerability details and remediation guidance.

## Problem This Solves

APIs are the attack surface of modern enterprise software and AI systems. BOLA, broken authentication, and SSRF are the most common API vulnerabilities in real-world breaches but are routinely missed in standard penetration tests. This tool automates OWASP API Top 10 coverage and produces an auditable report demonstrating API security testing methodology.

## Features

- 10 test cases covering the complete OWASP API Security Top 10 (2023): BOLA, Broken Auth, Mass Assignment, Rate Limiting, BFLA, Business Logic, SSRF, Security Misconfiguration, Inventory Management, Unsafe API Consumption
- Demo mode: runs against `sample_api_responses.json` -- no live target required
- Live mode: configurable via `TARGET_MODE=live LIVE_TARGET=http://your-api:8080`
- Risk scoring: Critical/High/Medium/Low with weighted 0-100 score
- Generates `API_Security_Assessment_Report.pdf` (8 pages) with: finding cards, HTTP request details, OWASP category coverage table, and remediation guidance per finding

## Screenshots of Actual Output

![Page 1 - Cover](screenshots/1.png)
![Page 2 - Executive Summary](screenshots/2.png)
![Page 3 - Findings Summary Table](screenshots/3.png)
![Page 4 - Critical Findings Detail](screenshots/4.png)
![Page 5 - High Findings Detail](screenshots/5.png)
![Page 6 - More High Findings](screenshots/6.png)
![Page 7 - Medium Findings](screenshots/7.png)
![Page 8 - OWASP Reference Table](screenshots/8.png)

## Requirements

```
pip install reportlab requests
# For live testing: Docker + DVAPI (Damn Vulnerable API)
```

## Usage

**Demo mode (no target needed):**
```bash
python3 api_security_tester.py
```

**Live mode against DVAPI:**
```bash
docker run -p 8080:8080 vulnerable-api/dvapi
TARGET_MODE=live LIVE_TARGET=http://localhost:8080 python3 api_security_tester.py
```

## Sample Output

```
API SECURITY TESTING LAB
OWASP API Security Top 10 (2023)
Target : DVAPI - Damn Vulnerable API
Tests  : 10

  [Critical] API-01 -- BOLA - Access Other User Objects
  [Critical] API-02 -- JWT Algorithm Confusion (none algorithm)
  [Critical] API-05 -- BFLA - Standard User Accessing Admin Functions
  [Critical] API-07 -- SSRF via Webhook URL Parameter
  [Critical] API-09 -- Unauthenticated Access to Legacy v1 API
  [High    ] API-04 -- Rate Limiting - No Throttling on Login Endpoint

Risk Score : 100/100 -- CRITICAL RISK
```

## OWASP API Top 10 Coverage

| Category | Test | Finding |
|---|---|---|
| API1:2023 Broken Object Level Authorization | BOLA enumeration | Critical |
| API2:2023 Broken Authentication | JWT alg=none | Critical |
| API3:2023 Broken Object Property Level Auth | Mass assignment | Critical |
| API4:2023 Unrestricted Resource Consumption | No rate limiting | High |
| API5:2023 Broken Function Level Authorization | Admin endpoint access | Critical |
| API6:2023 Unrestricted Business Flows | Negative price bypass | High |
| API7:2023 SSRF | Webhook SSRF to AWS metadata | Critical |
| API8:2023 Security Misconfiguration | Exposed Swagger docs | Medium |
| API9:2023 Improper Inventory Management | Live legacy v1 API | Critical |
| API10:2023 Unsafe API Consumption | Third-party response injection | High |
