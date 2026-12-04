#!/usr/bin/env python3
"""Apply model identifications to the raw catalog.
Usage: apply_identifications.py data/catalog.raw.json identifications.json"""
import json, sys

DOC, IDs = sys.argv[1], sys.argv[2]
doc = json.load(open(DOC))
ids = json.load(open(IDS))
if isinstance(ids, dict):
    ids = [ids]

by_id = {u["id"]: u for u in doc.get("unknowns", [])}
added, unresolved = 0, 0
for i in ids:
    u = by_id.get(i.get("id"))
    if not u:
        print(f"warning: unknown id {i.get('id')!r} skipped", file=sys.stderr)
        continue
    if i.get("name") and i.get("version") and i.get("confidence") in ("high", "medium"):
        doc["components"].append({
            "purl": i.get("purl") or f"pkg:generic/{i['name']}@{i['version']}",
            "source": "identified", "location": "host",
            "confidence": i["confidence"], "evidence": i.get("evidence", "")})
        added += 1
    else:
        doc["collection_gaps"].append({
            "collector": "list_unknowns.py",
            "reason": f"could not identify {u.get('path')} "
                      f"(confidence {i.get('confidence', '?')})"})
        unresolved += 1
done = {i["id"] for i in ids}
doc["unknowns"] = [u for uid, u in by_id.items() if uid not in done]

json.dump(doc, open(DOC, "w"), indent=1)
print(f"OK: {added} identified, {unresolved} recorded as gaps, "
      f"{len(doc['unknowns'])} unknowns left")
