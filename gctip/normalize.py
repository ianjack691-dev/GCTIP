from __future__ import annotations
import hashlib, re
from urllib.parse import urlsplit, urlunsplit
from dateutil import parser as dateparser
from datetime import datetime, timezone

def clean_url(url: str) -> str:
    try:
        p=urlsplit(url.strip())
        return urlunsplit((p.scheme.lower(),p.netloc.lower(),p.path.rstrip("/"),"",""))
    except Exception: return url.strip()

def fingerprint(title: str,url: str) -> str:
    basis=clean_url(url) or re.sub(r"\\W+"," ",title.lower()).strip()
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()

def parse_dt(value):
    if not value: return datetime.now(timezone.utc).isoformat()
    try:
        dt=dateparser.parse(str(value))
        if dt.tzinfo is None: dt=dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception: return datetime.now(timezone.utc).isoformat()

def infer_category(title,description="",default="cybersecurity_report"):
    t=f"{title} {description}".lower()
    rules=[(("ransomware","ransom"),"ransomware"),(("data breach","exposed data","leaked data","data leak"),"data_breach"),(("phishing","credential theft"),"phishing"),(("ddos","denial of service"),"ddos"),(("critical vulnerability","zero-day","zero day","actively exploited"),"actively_exploited_vulnerability"),(("malware","botnet","trojan"),"malware"),(("cyberattack","cyber attack","hackers breached","breach"),"cybersecurity_report")]
    for terms,cat in rules:
        if any(x in t for x in terms): return cat
    return default

def extract_country_mention(title,description=""):
    """Single country-name mention only; not proof of attack or victim location."""
    try:
        import pycountry
        t=f" {title} {description} ".lower(); hits=set()
        for c in pycountry.countries:
            names={c.name.lower()}
            for attr in ("official_name","common_name"):
                if getattr(c,attr,None): names.add(getattr(c,attr).lower())
            if any(len(n)>=5 and f" {n} " in t for n in names): hits.add(c.alpha_2)
        return next(iter(hits)) if len(hits)==1 else None
    except Exception: return None
