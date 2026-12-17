from __future__ import annotations
import os, logging, requests, feedparser
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from supabase import create_client
from gctip.sources import RSS_SOURCES
from gctip.normalize import fingerprint, parse_dt, infer_category, extract_country_mention

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("gctip")
UA = "GCTIP-open-source-threat-monitor/1.0"
TIMEOUT = 25

def get(url, headers=None, params=None):
    h = {"User-Agent": UA, "Accept": "application/json, application/rss+xml, application/xml"}
    if headers: h.update(headers)
    response = requests.get(url, headers=h, params=params, timeout=TIMEOUT)
    response.raise_for_status()
    return response

def make_record(title, url, published, summary, source_name, source_type, category, verification="unverified_report", external_id=None):
    title = (title or "Untitled record").strip()[:500]
    if not url: return None
    return {"fingerprint":fingerprint(title,url), "title":title, "url":url,
        "published_at":parse_dt(published), "summary":(summary or "")[:4000],
        "source_name":source_name, "source_type":source_type, "category":category,
        "verification_status":verification, "external_id":external_id,
        "first_seen_at":datetime.now(timezone.utc).isoformat()}

def collect_kev():
    data = get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").json()
    rows=[]
    for v in data.get("vulnerabilities",[]):
        cve=v.get("cveID","")
        row=make_record(f'{cve} — {v.get("vulnerabilityName","Known Exploited Vulnerability")}',
            f"https://nvd.nist.gov/vuln/detail/{cve}",v.get("dateAdded"),v.get("shortDescription",""),
            "CISA KEV","government_catalog","actively_exploited_vulnerability","catalog_confirmed",cve)
        if row: rows.append(row)
    return rows

def collect_nvd(days=7):
    end=datetime.now(timezone.utc); start=end-timedelta(days=days)
    params={"pubStartDate":start.strftime("%Y-%m-%dT%H:%M:%S.000"),"pubEndDate":end.strftime("%Y-%m-%dT%H:%M:%S.000"),"resultsPerPage":2000}
    key=os.getenv("NVD_API_KEY"); headers={"apiKey":key} if key else None
    data=get("https://services.nvd.nist.gov/rest/json/cves/2.0",headers,params).json()
    rows=[]
    for item in data.get("vulnerabilities",[]):
        cve=item.get("cve",{}); descs=cve.get("descriptions",[])
        desc=next((d.get("value","") for d in descs if d.get("lang")=="en"),"")
        cid=cve.get("id")
        row=make_record(cid,f"https://nvd.nist.gov/vuln/detail/{cid}",cve.get("published"),desc,"NVD CVE","government_catalog","vulnerability_advisory","catalog_confirmed",cid)
        if row: rows.append(row)
    return rows

def collect_rss():
    rows=[]
    for src in RSS_SOURCES:
        try:
            feed=feedparser.parse(get(src["url"]).content)
            for entry in feed.entries[:int(os.getenv("GCTIP_MAX_ITEMS_PER_SOURCE","150"))]:
                title=entry.get("title",""); summary=entry.get("summary",""); link=entry.get("link")
                row=make_record(title,link,entry.get("published") or entry.get("updated"),summary,src["name"],src["source_type"],infer_category(title,summary,src["default_category"]))
                if row and src["source_type"]=="media":
                    code=extract_country_mention(title,summary); row["country_code"]=code
                    row["country_attribution"]="text_mention_not_victim_location" if code else None
                if row: rows.append(row)
        except Exception as exc: log.exception("RSS source failed %s: %s",src["name"],exc)
    return rows

def main():
    load_dotenv()
    url,key=os.getenv("SUPABASE_URL"),os.getenv("SUPABASE_SERVICE_ROLE_KEY")
    if not url or not key: raise SystemExit("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required.")
    db=create_client(url,key); started=datetime.now(timezone.utc); stats=[]
    for name,fn in [("CISA KEV",collect_kev),("NVD CVE",collect_nvd),("RSS",collect_rss)]:
        try:
            rows=fn()
            for row in rows: db.table("incidents").upsert(row,on_conflict="fingerprint").execute()
            stats.append({"source_name":name,"status":"success","items_seen":len(rows),"error":None})
            log.info("%s: %d records",name,len(rows))
        except Exception as exc:
            log.exception("Collector failed: %s",name)
            stats.append({"source_name":name,"status":"error","items_seen":0,"error":str(exc)[:1000]})
        db.table("source_runs").insert({**stats[-1],"started_at":started.isoformat(),"finished_at":datetime.now(timezone.utc).isoformat()}).execute()
    if all(s["status"]=="error" for s in stats): raise SystemExit("All collectors failed.")

if __name__=="__main__": main()
