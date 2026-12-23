#!/usr/bin/env python3
"""
validate_exports.py: check the tracker and the generated STIX 2.1 bundle before they ship.

Checks
  1. STIX 2.1 schema: the bundle is run through the OASIS stix2-validator. Errors fail the run.
     Validator warnings (best-practice notes such as UUIDv4 ids) are not reported here, because the
     builder uses UUIDv5 ids on purpose so that ids stay stable between runs.
  2. Technique ids in TRACKER.md, read with the same parser build_exports.py uses:
       - MITRE ATLAS ids (AML.T####[.###]) against a pinned ATLAS data release (dist/v6 YAML)
       - MITRE ATT&CK ids (T####[.###], TA####) against pinned ATT&CK STIX bundles (Enterprise, Mobile)
     An id that is not in the pinned release fails the run.
     A revoked or deprecated ATT&CK id, and a technique name that no longer matches the release,
     are reported as warnings (they are mapping decisions for the maintainers). --strict fails on them.
  3. Optional --also-scan FILE: report retired, revoked or unknown ids written anywhere in FILE
     (for example the ATLAS/ATT&CK crosswalk the collection pipeline maps from). Warnings only.

Usage (from the repo root, after `python tools/build_exports.py`):
  python tools/validate_exports.py --atlas ATLAS-2026.11.yaml --attack enterprise-attack-20.1.json \
      --attack mobile-attack-20.1.json \
      [--also-scan .claude/skills/update-ai-threat-tracker/crosswalk.md] [--strict]
"""
import argparse, json, re, sys
from pathlib import Path

import yaml
from stix2validator import ValidationOptions, validate_file

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_exports as bx  # noqa: E402  (same id regex + TTP cell parser as the builder)

ANY_ID_RE = re.compile(r"\bAML\.T\d{4}(?:\.\d{3})?\b|(?<!AML\.)\b(?:T\d{4}(?:\.\d{3})?|TA\d{4})\b")


# ---------- reference data ----------
def load_atlas(path):
    """{id: full name} for every ATLAS technique in a v6 (2026.x) release file."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    techs = data["techniques"]
    out = {}
    for tid, t in techs.items():
        parent = tid.rsplit(".", 1)[0] if tid.count(".") == 2 else None
        out[tid] = f"{techs[parent]['name']}: {t['name']}" if parent in techs else t["name"]
    version = (data.get("collection") or {}).get("version", "?")
    return out, version


def load_attack(path):
    """{id: (full name, status, replacement)} for the techniques and tactics in one ATT&CK STIX bundle."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    objs = {o["id"]: o for o in data["objects"]}
    def ext_id(o):
        return next((r["external_id"] for r in o.get("external_references", [])
                     if r.get("source_name") == "mitre-attack"), None)
    revoked_by = {o["source_ref"]: o["target_ref"] for o in data["objects"]
                  if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"}
    names = {}
    for o in data["objects"]:
        if o["type"] in ("attack-pattern", "x-mitre-tactic") and ext_id(o):
            names.setdefault(ext_id(o), []).append(o)
    out = {}
    for eid, cands in names.items():
        live = [o for o in cands if not o.get("revoked") and not o.get("x_mitre_deprecated")]
        o = live[0] if live else cands[0]
        name = o["name"]
        if "." in eid and live:
            parent = names.get(eid.split(".")[0])
            if parent:
                name = f"{parent[0]['name']}: {o['name']}"
        if live:
            out[eid] = (name, "ok", None)
        elif o.get("revoked"):
            tgt = objs.get(revoked_by.get(o["id"], ""))
            out[eid] = (name, "revoked", f"{ext_id(tgt)} {tgt['name']}" if tgt else None)
        else:
            out[eid] = (name, "deprecated", None)
    coll = next((o for o in data["objects"] if o["type"] == "x-mitre-collection"), {})
    return out, f"{coll.get('name', '?')} v{coll.get('x_mitre_version', '?')}"


# ---------- checks ----------
def norm(s):
    s = re.sub(r"\([^)]*\)", "", s or "").replace("/", " or ")
    return re.sub(r"\s+", " ", s).strip().strip(".").lower()


def name_matches(given, full):
    """True if the name written in the tracker starts with the release's name for that id: the full
    'Parent: Sub' name, the sub-technique's own name, or (for a sub-technique) the parent's name."""
    g = norm(given)
    if not g:
        return True
    parts = full.split(": ")
    if len(parts) == 2 and g.startswith(norm(parts[0]) + ":"):
        return g.startswith(norm(full))  # 'Parent: Sub' written out, so the sub name must match too
    return any(g.startswith(norm(n)) for n in {full, *parts})


def check_stix(bundle_path):
    opts = ValidationOptions(version="2.1", silent=True)
    res = validate_file(str(bundle_path), opts)
    errors = []
    for obj in res.object_results:
        for e in obj.errors:
            errors.append(f"{obj.object_id}: {e}")
    if res.fatal:
        errors.append(f"fatal: {res.fatal.message}")
    return errors


def tracker_rows():
    """(line_no, row_name, id, name_given) for every technique id in a TRACKER.md TTP cell."""
    lines = bx.read(bx.DATA_MD).split("\n")
    recs, _ = bx.build_records()
    for r in recs:
        line_no = next((i + 1 for i, l in enumerate(lines)
                        if l.startswith("|") and r["ttp_md"] in l and r["brief_md"] in l), 0)
        for chunk in r["ttp"]:
            for mid in chunk["mitre"]:
                yield line_no, r["name"], mid, chunk["names"].get(mid, "")


def check_ids(atlas, attack):
    errors, warnings = [], []
    for line_no, row, mid, given in tracker_rows():
        where = f"TRACKER.md:{line_no} [{row[:60]}] {mid}"
        if mid.startswith("AML."):
            full = atlas.get(mid)
            if full is None:
                errors.append(f"{where}: not in the pinned ATLAS release (retired or mistyped)")
            elif not name_matches(given, full):
                warnings.append(f"{where}: written as '{given}', ATLAS name is '{full}'")
        else:
            info = attack.get(mid)
            if info is None:
                errors.append(f"{where}: not in the pinned ATT&CK release (mistyped or unknown)")
                continue
            full, status, repl = info
            if status != "ok":
                warnings.append(f"{where}: {status} in ATT&CK" + (f", replaced by {repl}" if repl else ""))
            elif not name_matches(given, full):
                warnings.append(f"{where}: written as '{given}', ATT&CK name is '{full}'")
    return errors, warnings


def scan_file(path, atlas, attack):
    warnings = []
    for i, line in enumerate(Path(path).read_text(encoding="utf-8").split("\n"), 1):
        for m in ANY_ID_RE.finditer(line):
            mid = m.group(0)
            if mid.startswith("AML."):
                if mid not in atlas:
                    warnings.append(f"{path}:{i} {mid}: not in the pinned ATLAS release")
            else:
                info = attack.get(mid)
                if info is None:
                    warnings.append(f"{path}:{i} {mid}: not in the pinned ATT&CK release")
                elif info[1] != "ok":
                    warnings.append(f"{path}:{i} {mid}: {info[1]} in ATT&CK"
                                    + (f", replaced by {info[2]}" if info[2] else ""))
    return warnings


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--bundle", default="stix/threat-actors-ai-stix2.1.json")
    ap.add_argument("--atlas", required=True, help="ATLAS data release YAML (dist/v6/ATLAS-<release>.yaml)")
    ap.add_argument("--attack", required=True, action="append",
                    help="ATT&CK STIX bundle, e.g. enterprise-attack-<v>.json (repeat to add mobile-attack)")
    ap.add_argument("--also-scan", action="append", default=[], help="extra file to scan for stale ids (warnings)")
    ap.add_argument("--strict", action="store_true", help="fail on warnings too")
    a = ap.parse_args()

    atlas, atlas_v = load_atlas(a.atlas)
    attack, attack_v = {}, []
    for path in a.attack:  # first file wins on a shared id (list Enterprise first)
        ids, v = load_attack(path)
        attack_v.append(v)
        for k, val in ids.items():
            attack.setdefault(k, val)
    print(f"Reference data: ATLAS {atlas_v} ({len(atlas)} techniques); {', '.join(attack_v)} ({len(attack)} ids)")

    stix_errors = check_stix(a.bundle)
    id_errors, id_warnings = check_ids(atlas, attack)
    for f in a.also_scan:
        id_warnings += scan_file(f, atlas, attack)

    def section(title, items):
        print(f"\n{title}: {len(items)}")
        for x in items:
            print(f"  - {x}")
    section("STIX 2.1 schema errors", stix_errors)
    section("Technique id errors", id_errors)
    section("Technique id warnings", id_warnings)

    failed = bool(stix_errors or id_errors or (a.strict and id_warnings))
    print("\nFAIL" if failed else "\nOK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
