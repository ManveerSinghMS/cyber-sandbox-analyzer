import os
import base64
import requests
from dotenv import load_dotenv

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")

def scan_url(target_url):
    # Step 1: Encode URL to Base64 (VT Requirement)
    url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")
    
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }

    print(f"[*] Scanning: {target_url}...")
    response = requests.get(api_url, headers=headers)

    if response.status_code == 200:
        result = response.json()
        stats = result['data']['attributes']['last_analysis_stats']
        
        print(f"[!] Results for {target_url}:")
        print(f"    - Malicious: {stats['malicious']}")
        print(f"    - Suspicious: {stats['suspicious']}")
        print(f"    - Harmless: {stats['harmless']}")
        
        return stats
    elif response.status_code == 404:
        print("[-] URL not found in VT database. It might be brand new.")
        return None
    else:
        print(f"[-] Error {response.status_code}: {response.text}")
        return None

if __name__ == "__main__":
    # Test it with a known suspicious-looking site (don't worry, we aren't visiting it!)
    test_url = "http://malware-traffic-analysis.net" 
    scan_url(test_url)