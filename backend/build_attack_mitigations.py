"""Extract ATT&CK technique -> mitigation links from the official Enterprise STIX bundle (amendment 16).

    python build_attack_mitigations.py --bundle PATH\\enterprise-attack.json

The bundle is MITRE's `mitre-attack/attack-stix-data` file `enterprise-attack/enterprise-attack.json`
(about 55 MB, not committed). Only live objects are used: revoked or deprecated mitigations, techniques
and relationships are skipped. Output: backend/data/attack_mitigations.json (committed, small).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "data" / "attack_mitigations.json"
SOURCE_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")


def _attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _live(obj: dict) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def extract(bundle: dict) -> dict:
    objects = bundle["objects"]
    collection = next((o for o in objects if o["type"] == "x-mitre-collection"), {})
    techniques = {o["id"]: _attack_id(o) for o in objects if o["type"] == "attack-pattern" and _live(o)}
    mitigations = {o["id"]: o for o in objects if o["type"] == "course-of-action" and _live(o) and _attack_id(o)}
    links: dict[str, set] = defaultdict(set)
    for o in objects:
        if (o["type"] == "relationship" and o.get("relationship_type") == "mitigates" and _live(o)
                and o["source_ref"] in mitigations and techniques.get(o["target_ref"])):
            links[techniques[o["target_ref"]]].add(_attack_id(mitigations[o["source_ref"]]))
    return {
        "attack_version": collection.get("x_mitre_version"),
        "attack_modified": collection.get("modified"),
        "source_url": SOURCE_URL,
        "technique_count": len(techniques),
        "mitigations": {_attack_id(m): {"name": m["name"],
                                        "url": f"https://attack.mitre.org/mitigations/{_attack_id(m)}"}
                        for m in sorted(mitigations.values(), key=_attack_id)},
        "techniques": {t: sorted(links[t]) for t in sorted(techniques.values()) if t},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    raw = args.bundle.read_bytes()
    data = extract(json.loads(raw))
    data = {"bundle_sha256": hashlib.sha256(raw).hexdigest(), **data}
    args.out.write_text(json.dumps(data, indent=1, sort_keys=False) + "\n", encoding="utf-8")
    linked = sum(1 for v in data["techniques"].values() if v)
    print(f"ATT&CK {data['attack_version']}: {data['technique_count']} techniques "
          f"({linked} with a mitigation), {len(data['mitigations'])} mitigations -> {args.out}")


if __name__ == "__main__":
    main()
