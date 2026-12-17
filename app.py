import os
import pandas as pd
import streamlit as st
from supabase import create_client

st.set_page_config(page_title="GCTIP | Global Cyber Threat Intelligence", page_icon="🛡️", layout="wide")
st.title("🛡️ GCTIP — Global Cyber Threat Intelligence & Prediction")
st.caption("Public-source monitoring • hourly collection target • transparent baseline forecasts")

def config(name):
    try: return st.secrets.get(name, os.getenv(name))
    except Exception: return os.getenv(name)

url, anon = config("SUPABASE_URL"), config("SUPABASE_ANON_KEY")
if not url or not anon:
    st.error("Dashboard not connected. Add SUPABASE_URL and SUPABASE_ANON_KEY to Streamlit secrets.")
    st.stop()

@st.cache_resource
def db_client(): return create_client(url, anon)
db = db_client()

@st.cache_data(ttl=300)
def load(table, order, limit=5000):
    try: return db.table(table).select("*").order(order, desc=True).limit(limit).execute().data or []
    except Exception as exc:
        st.error(f"Could not read {table}: {exc}")
        return []

records = load("incidents", "published_at")
forecasts = load("forecasts", "created_at", 100)
runs = load("source_runs", "started_at", 100)
df = pd.DataFrame(records)
if df.empty:
    st.warning("No records yet. Configure Supabase and run the GitHub Actions collector.")
    st.stop()

df["published_at"] = pd.to_datetime(df["published_at"], errors="coerce", utc=True)
now = pd.Timestamp.now(tz="UTC")
week = df[df.published_at >= now - pd.Timedelta(days=7)]
month = df[df.published_at >= now - pd.Timedelta(days=30)]
a,b,c,d = st.columns(4)
a.metric("Records · 7 days", f"{len(week):,}")
b.metric("Records · 30 days", f"{len(month):,}")
c.metric("Sources", int(df.source_name.nunique()))
d.metric("Countries mentioned", int(df.country_code.dropna().nunique()) if "country_code" in df else 0)
st.info("These are public reports, advisories and vulnerability records—not a complete count of attacks. RSS items are unverified until reviewed. Forecasts estimate future records in this dataset, not real-world attack probabilities.")

overview, register, country, methods = st.tabs(["Overview & forecasts", "Incident register", "Countries", "Sources & methodology"])
with overview:
    st.subheader("Seven-day record forecast")
    if forecasts:
        latest = {}
        for item in forecasts:
            latest.setdefault(item["category"], item)
        fdf = pd.DataFrame(latest.values())
        cols = [x for x in ["category","expected_count","lower_95","upper_95","confidence_label","observation_days","observed_count"] if x in fdf]
        st.dataframe(fdf[cols], use_container_width=True, hide_index=True)
        st.caption("Approximate Poisson ranges; confidence labels reflect data volume, not validated calibration.")
    else: st.warning("No forecast snapshots yet. Run the daily forecast workflow.")
    st.subheader("Published records over time")
    daily = month.assign(day=month.published_at.dt.date).groupby("day").size()
    if not daily.empty: st.line_chart(daily)
    st.subheader("Categories")
    if "category" in month: st.bar_chart(month.category.value_counts().head(12))
with register:
    st.subheader("Search and filter")
    cats = ["All"] + sorted(df.category.dropna().unique().tolist())
    chosen = st.selectbox("Category", cats)
    q = st.text_input("Search titles")
    view = df.copy()
    if chosen != "All": view = view[view.category == chosen]
    if q: view = view[view.title.fillna("").str.contains(q, case=False, regex=False)]
    cols = [x for x in ["published_at","title","category","verification_status","source_name","country_code","url"] if x in view]
    st.dataframe(view[cols].sort_values("published_at", ascending=False), use_container_width=True, hide_index=True, column_config={"url":st.column_config.LinkColumn("Source URL")})
    st.download_button("Download filtered CSV", view[cols].to_csv(index=False).encode(), "gctip_incidents.csv", "text/csv")
with country:
    st.subheader("Country mentions—not verified attribution")
    st.caption("A country is tagged only when one country name is detected in a report headline/summary. This does not prove that the country was attacked or that a victim is located there.")
    if "country_code" in df:
        counts = df.dropna(subset=["country_code"]).groupby("country_code").size().sort_values(ascending=False)
        st.metric("India — reports mentioning India", int(counts.get("IN", 0)))
        if not counts.empty:
            st.bar_chart(counts.head(30))
            st.dataframe(counts.rename("report_count").reset_index(), use_container_width=True, hide_index=True)
with methods:
    st.subheader("Collector health")
    if runs: st.dataframe(pd.DataFrame(runs), use_container_width=True, hide_index=True)
    st.subheader("Methodology and limitations")
    st.markdown("""
- **CISA KEV:** catalog of vulnerabilities known to be exploited; not a victim-level incident count.
- **NVD CVE:** vulnerability disclosures; not proof a vulnerability was exploited.
- **RSS:** public advisories/news reports, automatically classified and unverified.
- **Deduplication:** normalized URL fingerprint; reports about one event may remain separate if URLs differ.
- **Forecast:** smoothed Poisson baseline for new published records over seven days using a trailing 30-day window.
- **Country view:** text mentions only; not attack location, victim nationality, or country-level risk.
- **Not calibrated:** no claim to predict national outages, major attacks, or global cyber crises.
""")
    st.caption("Dashboard data cache: five minutes. GitHub scheduled jobs can be delayed.")
