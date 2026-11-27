# XBench

## CVE dashboard

Run `uv run xbench.web` to start the local catalog server at [127.0.0.1:8000](http://127.0.0.1:8000/).
Select **Sync** to fetch cvelistV5 and CISA KEV and update `web/cves.sqlite3`. A failed fetch leaves the last successful database available.

**Has runs** filters the catalog to CVEs with saved work directories. Expand a history to see recorded job states and agent usage. Runs without a final job state appear as **Outcome unreported**. The dashboard refreshes every five seconds.
