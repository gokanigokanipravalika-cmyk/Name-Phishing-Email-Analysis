
import re
from urllib.parse import urlparse

print("=" * 50)
print("       PHISHING EMAIL ANALYZER")
print("=" * 50)

# Sample email
sender = input("\nEnter sender email: ")
subject = input("Enter email subject: ")
body = input("Paste email message: ")

score = 0
findings = []

# 1. Check sender address
free_domains = ["gmail.com", "yahoo.com", "outlook.com"]

domain = sender.split("@")[-1].lower() if "@" in sender else ""

if "@" not in sender or "." not in domain:
    findings.append("Invalid sender email format")
    score += 2

# 2. Suspicious keywords
keywords = [
    "urgent", "verify", "password",
    "account suspended", "click here",
    "immediately", "bank details",
    "won a prize", "limited time"
]

text = (subject + " " + body).lower()

for word in keywords:
    if word in text:
        findings.append("Suspicious keyword: " + word)
        score += 1

# 3. Find URLs
urls = re.findall(r'https?://[^\s]+', body)

if urls:
    for url in urls:
        parsed = urlparse(url)
        domain_name = parsed.netloc.lower()

        findings.append("URL found: " + url)

        if parsed.scheme != "https":
            findings.append("URL does not use HTTPS")
            score += 1

        if re.search(r'\d+\.\d+\.\d+\.\d+', domain_name):
            findings.append("URL uses an IP address")
            score += 2

else:
    findings.append("No URLs found")

# 4. Check attachments mentioned
attachments = [".exe", ".zip", ".scr", ".bat", ".js"]

for ext in attachments:
    if ext in body.lower():
        findings.append("Potentially risky attachment: " + ext)
        score += 2

# 5. Display report
print("\n" + "=" * 50)
print("           ANALYSIS REPORT")
print("=" * 50)

print("\nSender:", sender)
print("Subject:", subject)

print("\nPhishing Indicators:")

if findings:
    for item in findings:
        print("[!] " + item)
else:
    print("No obvious indicators detected.")

print("\nRisk Score:", score)

if score >= 5:
    print("Result: HIGH RISK")
elif score >= 2:
    print("Result: MEDIUM RISK")
else:
    print("Result: LOW RISK")

print("\nNote: This is a basic educational tool.")
print("It cannot guarantee whether an email is safe.")

print("\nAnalysis completed!")
print("=" * 50)
