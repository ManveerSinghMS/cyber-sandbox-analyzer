import os
import requests
from dotenv import load_dotenv

# Load variables from .env
load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")

def test_virustotal_connection():
    # We'll check google.com to see if the API is alive
    url = "https://www.virustotal.com/api/v3/domains/google.com"
    headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }

    print("[*] Testing VirusTotal API connection...")
    response = requests.get(url, headers=headers)

    if response.status_code == 200:
        print("[+] Success! API is communicating correctly.")
        data = response.json()
        
        # Defensive check for categories
        attributes = data.get('data', {}).get('attributes', {})
        categories = attributes.get('categories', {})
        category = categories.get('Forcepoint', 'Unknown')
        
        print(f"[i] Domain Category (Forcepoint): {category}")
    else:
        print(f"[-] Error: {response.status_code}. Check your API key in the .env file.")

if __name__ == "__main__":
    if not VT_API_KEY:
        print("[-] Critical Error: VT_API_KEY not found in .env.")
    else:
        test_virustotal_connection()