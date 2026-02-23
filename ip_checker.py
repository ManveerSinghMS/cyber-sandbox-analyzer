import os
import requests
from dotenv import load_dotenv

load_dotenv()
ABUSE_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

def check_ip_reputation(ip_address):
    url = 'https://api.abuseipdb.com/api/v2/check'
    
    params = {
        'ipAddress': ip_address,
        'maxAgeInDays': '90'
    }
    
    headers = {
        'Accept': 'application/json',
        'Key': ABUSE_API_KEY
    }

    print(f"[*] Checking IP Reputation: {ip_address}...")
    response = requests.get(url, headers=headers, params=params)

    if response.status_code == 200:
        data = response.json()['data']
        score = data['abuseConfidenceScore']
        country = data['countryCode']
        usage = data['usageType']

        print(f"[!] IP Results for {ip_address}:")
        print(f"    - Abuse Confidence Score: {score}%")
        print(f"    - Country: {country}")
        print(f"    - Usage Type: {usage}")
        
        return data
    else:
        print(f"[-] Error {response.status_code}: {response.text}")
        return None

if __name__ == "__main__":
    # Test with a known public DNS (Google) - should be 0% abuse
    check_ip_reputation("8.8.8.8")