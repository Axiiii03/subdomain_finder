#!/usr/bin/env python3
import requests
from os import environ
import sys
import json
import csv
from dotenv import load_dotenv

def query_virustotal(apikey, domain):
    url = f'https://www.virustotal.com/api/v3/domains/{domain}/subdomains'
    headers = {
        'x-apikey': apikey,
        'accept': 'application/json'
    }
    try:
        response = requests.get(url, headers=headers)
        print(f"VirusTotal Status Code: {response.status_code}")  # Debug output
        
        if response.status_code != 200:
            print(f"VirusTotal query failed: {response.status_code}", file=sys.stderr)
            print(f"Response content: {response.text}")  # Debug output
            return []
            
        jdata = response.json()
        print(f"VirusTotal response data type: {type(jdata)}")  # Debug output
        
        # Extract subdomains from the response
        subdomains = []
        if 'data' in jdata:
            print(f"Found {len(jdata['data'])} items in response")  # Debug output
            for item in jdata['data']:
                if isinstance(item, dict):
                    subdomain = item.get('id', '')
                    if subdomain and isinstance(subdomain, str):
                        subdomains.append(subdomain)
        
        print(f"Found {len(subdomains)} subdomains from VirusTotal")  # Debug output
        return sorted(subdomains)
    except Exception as e:
        print(f"Error querying VirusTotal: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()  # Print full error traceback
        return []

def query_crtsh(domain):
    url = f'https://crt.sh/?q=%25.{domain}&output=json'
    try:
        print(f"Querying crt.sh for {domain}...")
        response = requests.get(url)
        if response.status_code != 200:
            print(f"crt.sh query failed for {domain}: {response.status_code}", file=sys.stderr)
            return []
        
        try:
            data = response.json()
        except json.JSONDecodeError as e:
            print(f"Failed to parse crt.sh response: {e}")
            print(f"Response content: {response.text[:200]}...")  # Print first 200 chars
            return []

        print(f"Retrieved {len(data)} certificate entries from crt.sh")
        
        subdomains = set()
        for entry in data:
            # Handle wildcard entries
            name_value = entry.get('name_value', '').lower()  # Convert to lowercase
            # Split on both newlines and commas (some entries use comma separation)
            for sub in name_value.replace(',', '\n').split('\n'):
                sub = sub.strip()
                if sub and sub.endswith(domain):  # Check for empty strings
                    # Remove any leading *. from wildcard entries
                    sub = sub.replace('*.', '')
                    subdomains.add(sub)
        
        print(f"Found {len(subdomains)} unique subdomains from crt.sh")
        
        # Debug: print first few subdomains
        sample_domains = list(sorted(subdomains))[:5]
        print(f"Sample subdomains: {', '.join(sample_domains)}...")
        
        return sorted(subdomains)
    except requests.exceptions.RequestException as e:
        print(f"Network error querying crt.sh: {e}", file=sys.stderr)
        return []
    except Exception as e:
        print(f"Error querying crt.sh: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return []

def save_to_csv(domain, vt_domains, crt_domains, filename='subdomains.csv'):
    print(f"\nProcessing results:")
    print(f"VT domains found: {len(vt_domains)}")
    print(f"crt.sh domains found: {len(crt_domains)}")
    
    # Combine and deduplicate domains using set
    all_domains = set(vt_domains) | set(crt_domains)
    print(f"Total unique domains after deduplication: {len(all_domains)}")
    
    # Write only the domains, one per line
    with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.writer(csvfile)
        sorted_domains = sorted(all_domains)
        for sub in sorted_domains:
            writer.writerow([sub])
    
    print(f"\nSaved {len(all_domains)} unique subdomains to {filename}")
    print("First few domains saved:")
    for domain in sorted_domains[:5]:
        print(f"- {domain}")

def main(apikey):
    domain = "Enter domain"
    vt_domains = query_virustotal(apikey, domain)
    crt_domains = query_crtsh(domain)
    save_to_csv(domain, vt_domains, crt_domains)
    for sub in sorted(set(vt_domains) | set(crt_domains)):
        print(sub)

if __name__ == '__main__':
    load_dotenv()
    apikey = environ.get('VTAPIKEY')
    main(apikey)