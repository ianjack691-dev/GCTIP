"""Public, machine-readable source configuration."""
RSS_SOURCES = [
    {"name":"CISA Alerts","url":"https://www.cisa.gov/news-events/cybersecurity-advisories.xml","source_type":"government_advisory","default_category":"vulnerability_advisory"},
    {"name":"The Hacker News","url":"https://feeds.feedburner.com/TheHackersNews","source_type":"media","default_category":"cybersecurity_report"},
    {"name":"BleepingComputer","url":"https://www.bleepingcomputer.com/feed/","source_type":"media","default_category":"cybersecurity_report"},
]
