"""Quick test of the Flask analyze endpoint."""
import requests

url = "http://127.0.0.1:5000/analyze"
files = {"scan_file": ("sample_scan.zip", open(r"sample_data\sample_scan.zip", "rb"), "application/zip")}
data = {"org_name": "Acme Financial Corp", "org_context": "A fintech company", "skip_llm": "on", "model": "llama3:8b"}

r = requests.post(url, files=files, data=data, allow_redirects=False)
print(f"Status: {r.status_code}")

if r.status_code == 200:
    html = r.text
    if "Report Generated Successfully" in html:
        print("OK: Result page loaded")
    if "Download PDF Report" in html:
        print("OK: Download link present")
    if "Total Findings" in html:
        print("OK: Findings stats shown")
    import re
    total = re.findall(r"stat-total.*?stat-value.*?(\d+)", html, re.DOTALL)
    crits = re.findall(r"stat-critical.*?stat-value.*?(\d+)", html, re.DOTALL)
    highs = re.findall(r"stat-high.*?stat-value.*?(\d+)", html, re.DOTALL)
    if total:
        print(f"Total findings: {total[0]}")
    if crits:
        print(f"Critical: {crits[0]}")
    if highs:
        print(f"High: {highs[0]}")
    # Extract download link
    dl = re.findall(r'href="(/download/[^"]+)"', html)
    if dl:
        print(f"Download URL: {dl[0]}")
        # Test download
        r2 = requests.get(f"http://127.0.0.1:5000{dl[0]}")
        print(f"Download status: {r2.status_code}, Size: {len(r2.content)} bytes")
elif r.status_code == 302:
    loc = r.headers.get("Location", "")
    print(f"Redirect to: {loc}")
