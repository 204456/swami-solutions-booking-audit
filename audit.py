"""Read-only Calendly / HubSpot audit. Python 3.10+, standard library only."""
import argparse
import json
from html import unescape
import os
import re
import time
from tempfile import NamedTemporaryFile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

CAL = "https://api.calendly.com"
CRM = "https://api.hubapi.com"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get(url, origin, token):
    target = urlsplit(url)
    if target.scheme != "https" or target.netloc != urlsplit(origin).netloc:
        raise ValueError("Unexpected API host.")
    request = Request(url, headers={
        "Authorization": f"Bearer {token.strip()}",
        "Accept": "application/json",
        "User-Agent": "SwamiSolutionsBookingAudit/1.0",
    })
    with build_opener(NoRedirect()).open(request, timeout=30) as response:
        return json.load(response)


def key(value):
    return str(value or "").strip().rstrip("/").rsplit("/", 1)[-1]


def calendly_events(token, start, end):
    user = get(f"{CAL}/users/me", CAL, token)["resource"]["uri"]
    events = {}
    for status in ("active", "canceled"):
        query = urlencode({"user": user, "status": status, "count": 100,
                           "min_start_time": start.isoformat(), "max_start_time": end.isoformat()})
        url = f"{CAL}/scheduled_events?{query}"
        seen = set()
        while url:
            if url in seen:
                raise ValueError("Calendly repeated a page.")
            seen.add(url)
            page = get(url, CAL, token)
            for event in page["collection"]:
                event_id = key(event["uri"])
                if not event_id:
                    raise ValueError("Calendly returned an empty event ID.")
                events[event_id] = event["status"]
            url = page["pagination"].get("next_page")
    return events


def hubspot_meetings(token, property_name, events):
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*", property_name):
        raise ValueError("Use the internal HubSpot meeting property name.")
    matched = defaultdict(list)
    absent_reference = 0
    outside_scope = 0
    query = {"limit": 100, "properties": f"{property_name},hs_meeting_outcome"}
    seen = set()
    while True:
        page = get(f"{CRM}/crm/v3/objects/meetings?{urlencode(query)}", CRM, token)
        for meeting in page["results"]:
            fields = meeting["properties"]
            reference = fields.get(property_name)
            if property_name == "hs_meeting_body":
                candidates = set(re.findall(
                    r'https://calendly\.com/events/([0-9a-fA-F-]{36})(?=[/?"\s<>]|$)',
                    unescape(reference or ""),
                ))
                event_id = next(iter(candidates)) if len(candidates) == 1 else ""
            else:
                event_id = key(reference)
            if not event_id:
                absent_reference += 1
            elif event_id in events:
                matched[event_id].append((meeting["id"], fields.get("hs_meeting_outcome")))
            else:
                outside_scope += 1
        after = page.get("paging", {}).get("next", {}).get("after")
        if after is None:
            return matched, absent_reference, outside_scope
        if after in seen:
            raise ValueError("HubSpot repeated a page cursor.")
        seen.add(after)
        query["after"] = after


def audit(events, matched, absent_reference, outside_scope):
    findings = []
    coverage_verified = bool(matched)
    for event_id, status in events.items():
        meetings = matched.get(event_id, [])
        if not meetings:
            issue = "missing_from_hubspot" if coverage_verified else "reference_unverified"
            findings.append({"event_id": event_id, "issue": issue})
        if len(meetings) > 1:
            findings.append({"event_id": event_id, "issue": "duplicate_in_hubspot",
                             "meeting_ids": [item[0] for item in meetings]})
        for meeting_id, outcome in meetings:
            normalized = (outcome or "").lower()
            if normalized not in {"scheduled", "completed", "no_show", "canceled", "cancelled"}:
                issue = "outcome_unverified"
            elif (status == "canceled") == (normalized in {"canceled", "cancelled"}):
                continue
            else:
                issue = "cancellation_mismatch"
            findings.append({"event_id": event_id, "meeting_id": meeting_id, "issue": issue,
                             "calendly_status": status, "hubspot_outcome": outcome})
    return {"events_checked": len(events), "matched_events": len(matched),
            "crm_rows_without_reference": absent_reference,
            "crm_rows_outside_selected_events": outside_scope, "findings": findings}


def run(args):
    if args.demo:
        return audit({"demo-1": "active", "demo-2": "active", "demo-3": "canceled"},
                     {"demo-2": [("200", "SCHEDULED"), ("201", "SCHEDULED")],
                      "demo-3": [("300", "SCHEDULED")]}, 0, 0)
    required = ("CALENDLY_TOKEN", "HUBSPOT_TOKEN")
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise ValueError("Missing environment settings: " + ", ".join(missing))
    now = datetime.now(timezone.utc)
    events = calendly_events(os.environ[required[0]], now - timedelta(days=args.days), now + timedelta(days=args.days))
    matched, absent_reference, outside_scope = hubspot_meetings(
        os.environ[required[1]], os.environ.get("HUBSPOT_EVENT_PROPERTY") or "hs_meeting_body", events)
    return audit(events, matched, absent_reference, outside_scope)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--interval", type=int, default=0, help="Repeat every N minutes while running.")
    parser.add_argument("--output", type=Path, default=Path("latest-audit.json"))
    args = parser.parse_args()
    if args.days < 1 or args.interval < 0:
        parser.error("--days must be positive and --interval must be nonnegative")
    while True:
        try:
            report = run(args)
            report["mode"] = "demo" if args.demo else "live"
            report["checked_at"] = datetime.now(timezone.utc).isoformat()
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent, delete=False) as output:
                temporary = Path(output.name)
                json.dump(report, output, indent=2)
                output.write("\n")
            try:
                temporary.replace(args.output)
            finally:
                temporary.unlink(missing_ok=True)
            count = len(report["findings"])
            print(f"{'ALERT' if count else 'OK'}: {count} findings. Report: {args.output}", flush=True)
        except (URLError, OSError, ValueError, KeyError) as error:
            print(f"ERROR: Audit did not finish ({error}). Any existing report is from an earlier run.", flush=True)
            if not args.interval:
                return 1
        if not args.interval:
            return 0
        time.sleep(args.interval * 60)


if __name__ == "__main__":
    raise SystemExit(main())
