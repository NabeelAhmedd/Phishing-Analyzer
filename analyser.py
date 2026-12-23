import email
import re
import argparse
from email import policy 
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlsplit
from colorama import Fore, Style, init
import ipaddress
import sys


init(autoreset=True)

URL_REGEX = re.compile(r"https?://[^\s\"'<>\]\)]+", re.IGNORECASE)

SUSPICIOUS_TLDS = [".zip", ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".jar", ".pif" ,".xyz" ,".top", ".club", ".info", ".biz", ".ru", ".cn", ".tk", ".ml", ".ga", ".cf", ".gq", ".click" , ".work" ,".tk"
]
URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "is.gd",
    "adf.ly",
    "cutt.ly",
    "t.co",
    "goo.gl"
]

BRAND_NAMES = {"paypal": ["paypal.com"], "amazon": ["amazon.com"], "apple": ["apple.com"], "microsoft": ["microsoft.com"], "google": ["google.com"], "facebook": ["facebook.com"], "netflix": ["netflix.com"], "bankofamerica": ["bankofamerica.com"], "chase": ["chase.com"], "wellsfargo": ["wellsfargo.com"], "citibank": ["citibank.com"], "hsbc": ["hsbc.com"], "barclays": ["barclays.com"], "deutschebank": ["deutschebank.com"]}

URGENCY_PHRASES = [ "act now", "urgent", "immediately", "verify your account",
    "suspended", "unusual activity", "click here", "limited time",
    "confirm your identity", "final notice", "failure to respond",
    "legal action", "unauthorized access", "security alert",]

def load_email(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)
    
def analyse_authentication(msg):
    auth_header = msg.get("Authentication-Results","")
    results = {"spf":"not found", "dkim":"not found", "dmarc": "not found"}

    for key in results:
        match = re.search(rf"{key}=(\w+)", auth_header, re.IGNORECASE)
        if match:
            results[key] = match.group(1).lower()
    return results

def extract_domain(address):
    match = re.search(r"@([\w.-]+)", address or "")
    return match.group(1).lower() if match else ""

def analyse_sender(msg):
    from_header = msg.get("From", "")
    return_path = msg.get("Return-Path", "")
    reply_to = msg.get("Reply-To", "")

    from_domain = extract_domain(from_header)
    return_domain = extract_domain(return_path)
    reply_domain = extract_domain(reply_to)

    findings = []
    if return_domain and return_domain != from_domain:
        findings.append(f"Return-Path domain '{return_domain}' does not match From domain '{from_domain}'.") 
    if reply_domain and from_domain and reply_domain != from_domain:
        findings.append(f"Reply-To domain '{reply_domain}' does not match From domain '{from_domain}'.")

    return { 
        "from_domain": from_domain,
        "mismatched_findings": findings
    }

def get_body_text(msg):
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    return payload.decode("utf-8", errors="replace")
                
    else:
            payload = msg.get_payload(decode=True)
            if payload:
                return payload.decode("utf-8", errors="replace")
    return body

def extract_urls(body):
    return list(dict.fromkeys(URL_REGEX.findall(body)))    

def analyse_urls(urls):
    findings = []
    # Normalise common character substitutions
    def normalize_domain(domain):
        return ( 
            domain.lower()
            .replace("0", "o")
            .replace("1", "l")
            .replace("3", "e")
            .replace("5", "s")
            .replace("7", "t")
            .replace("4", "a")
            .replace("8", "b")    
         )

    for url in urls:
        flags = []
        try :
            parsed = urlsplit(url)
            host = parsed.hostname 

            if not host:
                flags.append({
                    "url": url,
                    "flags": ["Invalid URL"]
                })
                continue
            host = host.lower().rstrip(".")

            #1. Check for suspicious TLDs
            if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
                flags.append("Suspicious Top-Level Domain")

            #2. Check for URL shorteners
            if any(
                host == shortener or host.endswith("." + shortener)
                for shortener in URL_SHORTENERS
            ):
                flags.append("URL Shortener")

            #3. IP_based URL 
            try:
                ipaddress.ip_address(host)
                flags.append("IP-based URL")
            except ValueError:
                pass

            #4. HTTP instead of HTTPS
            if parsed.scheme.lower() == "http":
                flags.append("Unencrypted HTTP")

            #5. Check for brand impersonation and misleading subdomains
            normalized_host = normalize_domain(host)
            for brand, legitimate_domains in BRAND_NAMES.items():
                legitimate = any(
                    host == domain or host.endswith("." + domain)
                    for domain in legitimate_domains
                )
                if legitimate:
                    continue
                if brand in normalized_host:
                    flags.append("possible brand impersonation")

                    # detect a brand appearing as a subdomain 
                    if any (
                        label == brand 
                        for label in host.split(".")[:-2]
                    ):
                        flags.append("misleading subdomain")

                    break 
        except ValueError:
         flags.append("Invalid URL")

        findings.append({
        "url": url,
        "flags": flags
         })
       
        
    return findings

def analyse_urgency_language(body):
    body_lower = body.lower()
    return [phrase for phrase in URGENCY_PHRASES if phrase in body_lower]

def calculate_risk_score(auth, sender, url_findings, urgency_hits):
    score = 0
    breakdown = {}
    reasons = []


    #1. email authentication checks
    auth_weights = {"spf": 15, "dkim": 10, "dmarc": 15}

    for check, points in auth_weights.items():
        if auth.get(check,"").lower() == "fail":
            score += points
            breakdown[check.upper()] = points
            reasons.append(f"{check.upper()} authentication failed.")

    #2. sender mismatch checks
    mismatches = sender.get("mismatched_findings", [])
    for finding in mismatches:
        if "Return-Path" in finding:
            score += 15
            breakdown["Return-Path mismatch"] = 15
            reasons.append(finding)

        elif "Reply-To" in finding:
            score += 15
            breakdown["Reply-To mismatch"] = 15
            reasons.append(finding) 

    #3. URL analysis analysis
    suspicious_url = any("Suspicious Top-Level Domain" in item["flags"] for item in url_findings)

    shortened_url = any("URL Shortener" in item["flags"] for item in url_findings)

    if suspicious_url:
        score += 15
        breakdown["Suspicious URL"] = 15
        reasons.append("Suspicious URL domain detected.")

    if shortened_url:
        score += 5
        breakdown["Shortened URL"] = 5
        reasons.append("Shortened URL detected.")

    #4. urgency language 
    if urgency_hits:
        score += 10
        breakdown["Urgency Language"] = 10
        reasons.append(f"Urgency-related phrases detected: {', '.join(urgency_hits)}")

    #5. Additional URL intelligence scoring
    all_url_flags = [
                flag
                for item in url_findings
                for flag in item["flags"]
            ]                 
        
    extra_url_weights = {
                "IP-based URL": 10,
                "Unencrypted HTTP": 3,
                "possible brand impersonation": 20,
                "misleading subdomain": 15,
            }
        
    for flag, points in extra_url_weights.items():
                if flag in all_url_flags:
                    score += points
                    breakdown[flag] = points
                    reasons.append(f"URL intelligence: {flag} detected.")



    #6. calculate final score 
    score = min(score, 100)

    #7. classify email 
    if score >= 75:
        classification = "Critical Risk"
    elif score >= 50:
        classification = "High Risk"
    elif score >= 25:
        classification = "Medium Risk"
    else:
        classification = "Low Risk"      



    return {
        "score": score,
        "classification": classification,
        "breakdown": breakdown,
        "reasons": reasons,
        
        }   
def get_status_color(status):
    status = status.lower()

    if status in ["pass", "low risk"]:
        return Fore.GREEN

    elif status in ["fail","high risk", "critical risk"]:
        return Fore.RED

    elif status in[ "medium risk", "not found"]:
        return Fore.YELLOW

    return Fore.WHITE

def analyse_single_email(email_path):
    try:
      msg = load_email(email_path)
     
    except OSError as e:
           print (Fore.RED + f"ERROR: Unable to read email files: {e}")
           return False
    
            
                  
    print("Subject:", msg.get("Subject"))
    print("From:",msg.get("From"))
    print("Date:", msg.get("Date"))
    
    auth = analyse_authentication(msg)
    print("SPF:", get_status_color(auth["spf"]) + auth["spf"].upper())
    print("DKIM:", get_status_color(auth["dkim"]) + auth["dkim"].upper())
    print("DMARC:", get_status_color(auth["dmarc"]) + auth["dmarc"].upper())

    sender = analyse_sender(msg)
    print("From Domain:", sender["from_domain"])
    print("Sender mismatches:", sender["mismatched_findings"])

    body = get_body_text(msg)
    urls = extract_urls(body)
    url_findings = analyse_urls(urls)
    print("URLs found:", url_findings)

    urgency_hits = analyse_urgency_language(body)
    print("urgency language found:", urgency_hits)

    # Risk scoring engine
    risk = calculate_risk_score(auth, sender, url_findings, urgency_hits)
    print("\n===========RISK ASSESSMENT===========")

    print("Risk Score:", risk["score"], "/100")
    classification = risk["classification"]
    print(
        "classification:",
        get_status_color(classification) + classification.upper()
    )
    print("\nRisk Breakdown:")

    for indicator, points in risk["breakdown"].items():
        print(f"{indicator}: +{points}")

    print("\nReasons:")

    for reason in risk["reasons"]:
        print("-", reason)

    print("=====================================")

    return True


if  __name__=="__main__":
    parser = argparse.ArgumentParser(
        description="Python Phishing Email Analyser"
    )

    parser.add_argument(
        "email_file",
        nargs="?",
        help = "path to the .eml file to analyse"
    )


    parser.add_argument(
        "--batch",
        metavar="FOLDER",
        help="Analyse all .eml files in a folder"
    )

    args = parser.parse_args()

    if args.email_file and args.batch:
        parser.error("Use either an email file or --batch, not both.")

    elif args.batch:
        folder = Path(args.batch)    

        if not folder.is_dir():
            print(Fore.RED + f"ERROR: folder not found:{folder}")
            sys.exit(1)

        email_files = sorted(
            path for path in folder.iterdir()
            if path.is_file() and path.suffix.lower() == ".eml"
        )    

        if not email_files:
            print(Fore.RED + "No .eml files found in this folder.")
            sys.exit(1)

        successful = 0 
        failed = 0 

        for email_path in email_files:
            print ("\nprocessing:",email_path.name)
            
            if analyse_single_email(email_path):
                successful +=1
            else:
                failed +=1


        print("\n============ BATCH SUMMARY ============")
        print("TOTAL files:", len(email_files))
        print("successfully analysed:",successful)
        print( "failed:", failed)
        print("=========================================")



    elif args.email_file:
        email_path = Path(args.email_file)

        if email_path.suffix.lower() != ".eml":
            print(Fore.RED + "ERROR: only .eml files are supported.")
            sys.exit(1)

        if not email_path.is_file():
           print(Fore.RED + f"ERROR: Email file not found: {email_path}")
           sys.exit(1)


        if not analyse_single_email(email_path):
            sys.exit(1)

    else:
        parser.error("provide an email file or use --batch FOLDER")


