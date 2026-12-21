#!/bin/sh
set -eu
cd "$(dirname "$0")"

exec python3 -B - <<'PY'
import json
from http.client import HTTPConnection, HTTPException
from pathlib import Path

from suite import MODELS, combine_reports, main, report_filename

endpoint = "http://127.0.0.1:11434/api/tags"
connection = HTTPConnection("127.0.0.1", 11434, timeout=10)
try:
    connection.request("GET", "/api/tags")
    response = connection.getresponse()
    if response.status != 200:
        raise ValueError(f"HTTP {response.status}")
    installed = {entry["name"] for entry in json.loads(response.read())["models"]}
except (OSError, HTTPException, ValueError, KeyError, TypeError) as exc:
    raise SystemExit(f"Could not list installed models at {endpoint}: {exc}")
finally:
    connection.close()

results = Path("results")
results.mkdir(exist_ok=True)
reports = []
for tag in MODELS:
    # The tags API can spell an unqualified model with its default tag.
    if tag not in installed and f"{tag}:latest" not in installed:
        print(f"Skipping {tag}: tag is missing locally.", flush=True)
        continue
    output = results / report_filename(tag)
    print(f"Running {tag}", flush=True)
    main(["--model", tag, "--output", str(output)])
    reports.append(output)

summary = results / "summary.md"
combine_reports(reports, summary)
print(f"Wrote {summary} from {len(reports)} model report(s).")
PY
