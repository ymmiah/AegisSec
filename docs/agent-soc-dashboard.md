# Agent communication security V5: SOC events and dashboard

Opt-in local event persistence and report investigation, based on V4.
No live service, polling, packet inspection or central SIEM integration.

## Host integration

Use a private, host-controlled directory and a distinct redaction key for
each tenant. Keep keys outside source control and model context.

```python
import json
from aegissec_agent.soc_events import EventStore

# One-time setup (key loaded from the approved host secret store):
# EventStore.provision("/private/soc.db", tenant="demo", redaction_key=key)
store = EventStore("/private/soc.db", tenant="demo", redaction_key=key)
# result is the existing MonitoredTransport.evaluate(...) result.
status = store.record(authenticated_connection, result.telemetry)
# Alert separately on any status except STORED or NO_EVENTS.
# For mandatory audit, withhold forwarding on storage failure or unavailable
# telemetry; original transport and native tool authorisation still apply.
# Export only to an authorised private location:
report = store.report(limit=1000)
with open("/private/report.json", "x", encoding="utf-8") as output:
    json.dump(report, output)
```

The store records threshold crossings and explicit telemetry gaps, not a
complete per-message audit. Events have random IDs, UTC receipt times,
protocol, keyed pseudonymous endpoint and agent IDs, and bounded rule metadata.
The database is tenant-bound; a different redaction key cannot silently
reopen it. Pseudonyms are not anonymous data. Protect keys, records and
exports using organisational access controls, retention and permissions.
Never expose the store path or report export to a model-controlled tool.

Each transaction stores a whole observation or none. Capacity defaults to
50,000 rows and retention to seven days; expiration is applied during record
and export operations. Schedule trusted retention maintenance if idle.
A full database returns an explicit failure instead of discarding retained
events. A missing database is not silently recreated. SQLite deletion is
not guaranteed secure erasure; configure disk encryption and backup policies.
This is not tamper-evident storage or a distributed system.

## Dashboard

Open [Agent Security Operations](agent-security.html) from the local site
or host the static files using the existing documentation site. Import a
redacted JSON export or use the explicitly labelled synthetic demo.
Filter by protocol, alert type and pseudonymous agent; inspect counts,
paginated events and threshold values, then export filtered JSON.
Filtered exports retain the original generation time and mark truncation
when records are removed. Synthetic examples cannot be exported as evidence.
No browser upload, network API, local storage or remote dependency is used
by this page. A restrictive CSP and text-only DOM insertion limit exposure
to untrusted reports. Reports are bounded to 5 MB and 5,000 rows.

Alert counts are not message counts or attack counts. A truncated, stale,
or missing report does not prove that the system is safe. There is no live
ingestion, user authentication, access control, incident case management,
verified provenance, or automatic agent isolation in the browser page.
Do not commit real reports to the public documentation site. To deploy a
live organisational dashboard, add authenticated backend ingestion,
tenant-scoped authorisation, pagination, durable queues, integrity controls
and appropriate alert delivery.

## Validation

```bash
python -m unittest discover -s tests -p test_soc_events.py -v
```

Synthetic fixtures cover persistence, pseudonymisation, scope restrictions,
retention, capacity, atomic batches, missing stores and report truncation.
Manual browser check: load the synthetic demo, filter by MCP and alert type,
verify counts and pagination; import an authorised redacted fixture and
export a filtered report; reject malformed or oversized JSON. No live
production evidence is supplied.

Next: approval-bound incident-response plans and containment integration.
