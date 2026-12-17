# GCTIP — Global Cyber Threat Intelligence & Prediction

Public-source cyber incident monitoring dashboard. Forecasts estimate published records in the collected dataset, not real-world attack probabilities. Country tags are based on mentions in source text and are not proof of victim location or attribution.

## Setup

1. Create a Supabase project and run `sql/schema.sql` in the SQL editor.
2. Add GitHub repository secrets: `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and optionally `NVD_API_KEY`.
3. Run the GitHub Actions collection workflow.
4. Deploy `app.py` on Streamlit Community Cloud and set `SUPABASE_URL` and `SUPABASE_ANON_KEY` in app secrets.

See the methodology section in the dashboard before interpreting counts or forecasts. RSS items are reports, CISA KEV is a known-exploited-vulnerability catalog, and NVD CVEs are vulnerability disclosures; none alone proves a particular victim incident.
