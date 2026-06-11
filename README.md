# ThreatIntel Pipeline 🌐
**Automated Threat Intelligence Aggregation and Deduplication Framework**

<p align="center">
  <img src="https://img.shields.io/badge/Security-Threat_Intelligence-darkred.svg?style=for-the-badge" alt="Security Badge">
  <img src="https://img.shields.io/badge/Language-Python_3-blue.svg?style=for-the-badge" alt="Python Badge">
</p>

## The Problem
Security Operations Center (SOC) analysts often waste critical response time manually scraping open-source threat feeds (OSINT) to identify malicious IP addresses. Without automated deduplication, adding these disparate lists to enterprise firewalls causes performance degradation and high false-positive rates.

## The Solution: ThreatIntel Pipeline
This Python-based framework asynchronously aggregates data from top-tier Open Source Threat Intelligence feeds (like Spamhaus, Emerging Threats, and Feodo Tracker). It utilizes robust regex heuristics to parse raw text, deduplicates the IP addresses, removes benign whitelisted IPs (e.g., Localhost, Google DNS), and compiles a single, lightweight `compiled_blocklist.txt` ready for immediate firewall ingestion.

### Core Features
- **Concurrent Polling**: Uses `ThreadPoolExecutor` to fetch multiple remote threat feeds asynchronously.
- **Regex Extraction**: Agnostic text parsing extracts IPv4 addresses from any formatted or unformatted text response.
- **Auto-Whitelisting**: Hardcoded safe-list prevents accidental blocking of critical infrastructure.

## Quick Start
```bash
python aggregator.py
```
*The script will output a file named `compiled_blocklist.txt` in the current directory containing strictly valid, deduplicated malicious IP addresses.*

## Testing Protocol
We enforce a strict SDLC. Run the included unit tests to verify the IP extraction logic and validation constraints before deploying to production:
```bash
python test_aggregator.py
```
