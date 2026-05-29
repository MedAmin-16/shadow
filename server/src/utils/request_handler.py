import sys
import json
import requests
import urllib3
import socket
import re
from concurrent.futures import ThreadPoolExecutor

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def get_subdomains(domain):
    subdomains = set()
    # crt.sh
    try:
        res = requests.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=15)
        if res.status_code == 200:
            for item in res.json():
                name = item['name_value']
                if '\n' in name:
                    for sub in name.split('\n'):
                        subdomains.add(sub.replace('*.', ''))
                else:
                    subdomains.add(name.replace('*.', ''))
    except: pass

    # web.archive.org
    try:
        res = requests.get(f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&collapse=urlkey", timeout=15)
        if res.status_code == 200:
            for item in res.json()[1:]:
                url = item[2]
                match = re.search(r'://([^/]+)', url)
                if match:
                    subdomains.add(match.group(1))
    except: pass
    
    return [s for s in subdomains if s.endswith(domain)]

def resolve_dns(subdomain):
    try:
        ip = socket.gethostbyname(subdomain)
        return {"subdomain": subdomain, "ip": ip, "active": True}
    except:
        return {"subdomain": subdomain, "active": False}

def probe_http(url, headers=None):
    try:
        target_url = url if url.startswith('http') else f"http://{url}"
        res = requests.get(target_url, headers=headers, verify=False, timeout=10, allow_redirects=True)
        
        title = ""
        title_match = re.search(r'<title>(.*?)</title>', res.text, re.I)
        if title_match:
            title = title_match.group(1).strip()

        return {
            "url": res.url,
            "status": res.status_code,
            "server": res.headers.get('Server', 'Unknown'),
            "content_length": len(res.content),
            "title": title,
            "headers": dict(res.headers),
            "body": res.text,
            "ip": socket.gethostbyname(res.url.split('//')[1].split('/')[0])
        }
    except Exception as e:
        return {"error": str(e), "url": url}

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Missing arguments"}))
        sys.exit(1)
        
    mode = sys.argv[1]
    
    if mode == "discovery":
        domain = sys.argv[2]
        subs = get_subdomains(domain)
        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(executor.map(resolve_dns, subs))
        print(json.dumps([r for r in results if r['active']]))
        
    elif mode == "probe":
        url = sys.argv[2]
        headers = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
        print(json.dumps(probe_http(url, headers)))
        
    elif mode == "request":
        # Standard request execution
        method = sys.argv[2].upper()
        url = sys.argv[3]
        headers = json.loads(sys.argv[4]) if len(sys.argv) > 4 else {}
        data = sys.argv[5] if len(sys.argv) > 5 else None
        try:
            res = requests.request(method, url, headers=headers, data=data, verify=False, timeout=15, allow_redirects=False)
            print(json.dumps({
                "status": res.status_code,
                "headers": dict(res.headers),
                "body": res.text,
                "url": res.url,
                "ip": socket.gethostbyname(res.url.split('//')[1].split('/')[0])
            }))
        except Exception as e:
            print(json.dumps({"error": str(e)}))
