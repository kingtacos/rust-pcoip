"""Pull every node of a studio network (full parameters + wrangle code) through
Session Tools' own client (studio transport as switched, normally pcoip),
read-only and without cooking, into a JSON file (2026-10-12). One bridge call
per node (inspect_node with its snippet), so it is slow (491 nodes: about 5
minutes over PCoIP); Session Tools T48 (snapshot_network) is the planned
one-call replacement.

    ~/Documents/Codex/Houdini-Session-Tools/.venv/bin/python -E -s houdini_pull_network.py ROOT OUT.json
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.expanduser("~/Documents/Codex/Houdini-Session-Tools"))
from houdini_session_tools import client, pcoip  # noqa: E402

root, out = sys.argv[1], sys.argv[2]
print("transport:", pcoip.transport(), flush=True)
started = time.monotonic()
calls = 0
received = 0


def call(method, **params):
    global calls, received
    value = client.call_connection("studio", method, **params)
    calls += 1
    received += len(json.dumps(value, default=str, separators=(",", ":")))
    return value


paths, offset = [], 0
while offset is not None:
    page = call("inspect_network", path=root, depth=2, limit=150, offset=offset)
    paths += [n["path"] for n in page["nodes"]]
    offset = page.get("next_offset")
print("nodes listed: %d (%d calls, %.1f s)" % (len(paths), calls, time.monotonic() - started), flush=True)

nodes, failures = {}, {}
for i, path in enumerate(paths):
    rows, page_offset = [], 0
    try:
        while page_offset is not None:
            row = call("inspect_node", path=path, parameters=None, include_snippet=True,
                       include_defaults=False, limit=150, offset=page_offset)
            rows.append(row)
            page_offset = row.get("next_offset") if isinstance(row, dict) else None
        nodes[path] = rows[0] if len(rows) == 1 else {"pages": rows}
    except Exception as error:
        failures[path] = "%s: %s" % (type(error).__name__, error)
    if (i + 1) % 25 == 0:
        print("%d/%d nodes, %d calls, %.0f KB, %.0f s" % (i + 1, len(paths), calls, received / 1024,
                                                         time.monotonic() - started), flush=True)
        json.dump({"root": root, "nodes": nodes, "failures": failures}, open(out, "w"), default=str)

elapsed = time.monotonic() - started
json.dump({"root": root, "nodes": nodes, "failures": failures,
           "stats": {"calls": calls, "bytes": received, "seconds": round(elapsed, 1)}}, open(out, "w"), default=str)
print("done: %d nodes, %d failures, %d calls, %.0f KB received, %.0f s (%.1f KB/s)" % (
    len(nodes), len(failures), calls, received / 1024, elapsed, received / 1024 / elapsed), flush=True)
