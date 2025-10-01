import dns.resolver
import requests
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import multiprocessing

# === CONFIG ===
INPUT_FILE = "subdomains.csv"
OUTPUT_FILE = "validated_subdomains.csv"
DNS_TIMEOUT = 3
HTTP_TIMEOUT = 5
MAX_WORKERS = multiprocessing.cpu_count() * 5  # Dynamic based on CPU cores

# === DNS Resolver ===
resolver = dns.resolver.Resolver()
resolver.timeout = DNS_TIMEOUT
resolver.lifetime = DNS_TIMEOUT

def resolve_dns(domain):
    try:
        answers = resolver.resolve(domain, 'A')
        ips = [ip.address for ip in answers]
        print(f"[+] DNS: {domain} -> {ips}")
        return ips
    except Exception as e:
        print(f"[-] DNS failed: {domain} - {e}")
        return []

def check_http(domain):
    for scheme in ["http", "https"]:
        try:
            url = f"{scheme}://{domain}"
            r = requests.get(url, timeout=HTTP_TIMEOUT, allow_redirects=True)
            print(f"[+] HTTP: {url} -> {r.status_code}")
            return scheme, r.status_code
        except requests.RequestException as e:
            print(f"[-] HTTP {scheme.upper()} failed for {domain}: {e}")
            continue
    return None, None

def process_domain(domain):
    domain = domain.strip()
    if not domain:
        return None
    print(f"[~] Processing: {domain}")
    ips = resolve_dns(domain)
    scheme, status = check_http(domain)
    return {
        "Subdomain": domain,
        "Resolved IPs": ", ".join(ips) if ips else "Unresolved",
        "HTTP Scheme": scheme if scheme else "No response",
        "HTTP Status": status if status else "N/A"
    }

# === Main Execution ===
start_time = time.time()

with open(INPUT_FILE, 'r') as f:
    domains = [line.strip() for line in f if line.strip()]

results = []
with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
    futures = {executor.submit(process_domain, domain): domain for domain in domains}
    for future in as_completed(futures):
        result = future.result()
        if result:
            results.append(result)

# === Write Output ===
with open(OUTPUT_FILE, 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=["Subdomain", "Resolved IPs", "HTTP Scheme", "HTTP Status"])
    writer.writeheader()
    for row in results:
        writer.writerow(row)

duration = round(time.time() - start_time, 2)
print(f"\n✅ Done. {len(results)} domains processed in {duration} seconds.")
print(f"📄 Results saved to: {OUTPUT_FILE}")
