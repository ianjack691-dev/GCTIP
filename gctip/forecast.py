from __future__ import annotations
from datetime import datetime, timedelta, timezone
from collections import defaultdict
from scipy.stats import poisson

CATEGORIES=["all_reported_records","ransomware","data_breach","phishing","ddos","malware","actively_exploited_vulnerability","vulnerability_advisory","cybersecurity_report"]

def poisson_forecast(daily_counts,horizon_days=7,prior_rate=0.25):
    """Smoothed Poisson baseline for dataset records, not real-world attack rates."""
    n=len(daily_counts); total=sum(max(0,int(x)) for x in daily_counts)
    prior_shape=1.0; prior_beta=1.0/max(prior_rate,1e-6)
    mean=horizon_days*(prior_shape+total)/(prior_beta+n)
    return {"expected_count":round(mean,3),"lower_95":int(poisson.ppf(.025,mean)),"upper_95":int(poisson.ppf(.975,mean)),"observed_count":total,"observation_days":n,"confidence_label":"low" if total<10 or n<14 else ("moderate" if total<50 else "model-dependent"),"method":"smoothed Poisson baseline; approximate predictive interval"}

def build_forecasts(rows,now=None):
    now=now or datetime.now(timezone.utc); start=now-timedelta(days=30)
    counts=defaultdict(lambda:[0]*30)
    for row in rows:
        try:
            dt=datetime.fromisoformat(row["published_at"].replace("Z","+00:00"))
            if dt<start or dt>now: continue
            day=(dt.date()-start.date()).days
            if 0<=day<30:
                counts["all_reported_records"][day]+=1
                counts[row.get("category") or "cybersecurity_report"][day]+=1
        except Exception: continue
    result=[]
    for cat in CATEGORIES:
        f=poisson_forecast(counts[cat],7)
        result.append({"category":cat,"horizon_days":7,**f,"as_of":now.isoformat(),"interpretation":"Forecast of newly published records in this dataset, not all real-world attacks."})
    return result

def store_forecasts(db):
    start=(datetime.now(timezone.utc)-timedelta(days=30)).isoformat()
    rows=db.table("incidents").select("published_at,category").gte("published_at",start).execute().data or []
    for item in build_forecasts(rows): db.table("forecasts").insert(item).execute()
    return len(CATEGORIES)

if __name__=="__main__":
    import os
    from dotenv import load_dotenv
    from supabase import create_client
    load_dotenv(); db=create_client(os.environ["SUPABASE_URL"],os.environ["SUPABASE_SERVICE_ROLE_KEY"])
    print(f"Stored {store_forecasts(db)} forecast rows")
