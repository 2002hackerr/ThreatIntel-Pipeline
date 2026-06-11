import urllib.request
import re
import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor

# Configure logging for standard SOC output
logging.basicConfig(level=logging.INFO, format='%(asctime)s - [ThreatIntel] %(levelname)s - %(message)s')

# Highly reputable Open-Source Threat Intelligence Feeds
FEEDS = [
    "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
]

# A safe-list of critical IPs that should NEVER be blocked (e.g. Google DNS, Localhost)
WHITELIST = {
    "127.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "0.0.0.0",
    "255.255.255.255"
}

def is_valid_ipv4(ip_str):
    try:
        ip = ipaddress.IPv4Address(ip_str)
        # We only want public, globally routable IPs to block
        if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            return False
        return True
    except ipaddress.AddressValueError:
        return False

def fetch_feed(url):
    logging.info(f"Fetching threat data from: {url}")
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.read().decode('utf-8', errors='ignore')
    except Exception as e:
        logging.error(f"Failed to fetch {url}: {e}")
        return ""

def extract_ips(text):
    """Uses regex to aggressively extract all IPv4 patterns from raw text."""
    # Standard IPv4 Regex
    pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    return pattern.findall(text)

def build_blocklist():
    logging.info("Initiating Automated Threat Intelligence Aggregation...")
    
    raw_text = ""
    with ThreadPoolExecutor(max_workers=3) as executor:
        results = executor.map(fetch_feed, FEEDS)
        for r in results:
            raw_text += r + "\n"

    logging.info("Extracting IP addresses via regex heuristics...")
    extracted_ips = extract_ips(raw_text)
    
    logging.info(f"Total IPs extracted pre-filtering: {len(extracted_ips)}")
    
    # Deduplicate and filter
    final_blocklist = set()
    for ip in extracted_ips:
        if is_valid_ipv4(ip) and ip not in WHITELIST:
            final_blocklist.add(ip)

    logging.info(f"Total Unique Malicious IPs after deduplication and whitelisting: {len(final_blocklist)}")
    
    # Write to local file
    output_file = "compiled_blocklist.txt"
    try:
        with open(output_file, "w") as f:
            f.write("# ThreatIntel Pipeline - Auto-Generated Blocklist\n")
            for ip in sorted(list(final_blocklist), key=lambda ip: ipaddress.IPv4Address(ip)):
                f.write(f"{ip}\n")
        logging.info(f"Successfully compiled blocklist to {output_file}")
    except Exception as e:
        logging.error(f"Failed to write blocklist: {e}")

if __name__ == "__main__":
    build_blocklist()
