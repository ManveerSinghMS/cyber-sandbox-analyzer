import socket
import json
from datetime import datetime
from scanner import scan_url
from ip_checker import check_ip_reputation

def get_ip_from_url(url):
    """Extracts the IP address from a given URL/Domain."""
    try:
        domain = url.replace("https://", "").replace("http://", "").split("/")[0]
        ip_address = socket.gethostbyname(domain)
        return ip_address
    except Exception as e:
        print(f"[-] Could not resolve IP for {url}: {e}")
        return None

def save_to_json(url, vt_data, abuse_data):
    """Saves the scan results to a timestamped JSON file."""
    report = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_url": url,
        "virus_total_stats": vt_data,
        "abuse_ipdb_stats": abuse_data
    }
    
    # Create a unique filename based on the current time
    filename = f"report_{int(datetime.now().timestamp())}.json"
    with open(filename, "w") as f:
        json.dump(report, f, indent=4)
    print(f"[+] Detailed report saved to: {filename}")

def run_analysis(target_url):
    print(f"\n{'='*50}")
    print(f"SEARCHING INTELLIGENCE FOR: {target_url}")
    print(f"{'='*50}\n")

    # 1. Scan the URL with VirusTotal
    vt_results = scan_url(target_url)

    # 2. Get the IP and scan with AbuseIPDB
    ip_addr = get_ip_from_url(target_url)
    abuse_results = check_ip_reputation(ip_addr) if ip_addr else None

    # 3. Final Verdict Logic
    print(f"\n{'='*50}")
    print("FINAL VERDICT:")
    
    is_malicious = False
    if vt_results and vt_results.get('malicious', 0) > 0:
        is_malicious = True
    if abuse_results and abuse_results.get('abuseConfidenceScore', 0) > 20:
        is_malicious = True

    if is_malicious:
        print(" [!!!] STATUS: SUSPICIOUS / MALICIOUS [!!!]")
        print(" Recommendation: DO NOT visit this site. Block at firewall.")
    else:
        print(" [+] STATUS: CLEAN / LOW RISK")
        print(" Recommendation: No immediate threats detected.")
    print(f"{'='*50}\n")

    # 4. Save the evidence
    save_to_json(target_url, vt_results, abuse_results)

if __name__ == "__main__":
    user_input = input("Enter a URL to analyze: ")
    run_analysis(user_input)