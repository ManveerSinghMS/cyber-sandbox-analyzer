# 🛡️ Cyber Sandbox Analyzer
An automated URL and IP Intelligence tool designed to speed up the initial phases of incident response.

## 🚀 Features
- **URL Analysis**: Uses VirusTotal API to check against 70+ antivirus engines.
- **IP Reputation**: Correlates the host IP with AbuseIPDB to find known attackers.
- **Automated Reporting**: Generates JSON evidence for every scan.
- **Risk Scoring**: Implements a simple weighted logic for final verdicts.

## 🛠️ Setup
1. Clone the repo.
2. Create a `.env` file with your `VT_API_KEY` and `ABUSEIPDB_API_KEY`.
3. Install dependencies: `pip install -r requirements.txt`.
4. Run: `python analyzer.py`.

## 🎓 Academic Context
Built as a demonstration of **API Integration, Data Correlation, and Defensive Automation** for my Master's in Cybersecurity application.