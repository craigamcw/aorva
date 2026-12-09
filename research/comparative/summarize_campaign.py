#!/usr/bin/env python3
"""Aorva comparative failure-resilience — cross-repetition summary verifier.

Review 44 H03: this verifier verifies the ACTUAL repetition evidence, not
just previously generated reports, and never mutates it. It performs every
advertised provenance check:

  1. exactly three repetition directories (campaign-r1/r2/r3, no extras);
  2. exactly 35 unique expected pairs per repetition (from the oracle
     report AND from the run directories on disk);
  3. the producing revision is identical across repetitions AND matches
     the campaign-pinned revision recorded in campaign-manifest.txt;
  4. a clean recorded source state (tree_dirty_files=0 in every
     provenance-final.txt);
  5. identical required source fingerprints across repetitions — harness,
     ablation overlays, oracle, oracle self-tests, expectations table and
     BOTH runners — verified against the sources-manifest.txt files AND
     against the archived sources/ copies where present;
  6. complete per-repetition manifest coverage: every SHA256SUMS line
     names an existing file whose digest actually matches (recomputed
     here, in read-only fashion);
  7. identical applied expectation digests: the ACTUAL applied file is
     hashed here (the recorded digest file is NOT trusted); the real
     applied EXPECTED_OUTCOMES-applied.json, its recorded digest, the
     campaign expectation file and the pinned digest must all agree;
  8. the applied expectations carry schema comparative-expectations-v2.2
     for campaign executions;
  9. actual per-pair measured outcomes are consistent across repetitions
     (records loaded from each repetition's run directories and compared
     field-by-field, EXCLUDING volatile timing and generated run/fixture
     identifiers; everything else is compared, including recovery-timeline
     stages, receiver evidence, admission outcomes, canonical receipt
     evidence and accounting snapshots);
 10. successful recorded oracle and overall exits;
 11. zero INDEPENDENTLY derived residual resources: the baseline->final
     inventory diff is recomputed from each repetition's inventory files
     and must be empty, and pre-existing resources must be preserved.

Nothing inside the repetition directories is rewritten: revalidation is
read-only (no report regeneration, no manifest regeneration). The ONLY
files written are campaign-summary.json and campaign-evidence-manifest.txt
at the campaign parent; the evidence manifest covers all repetition
evidence and summary files.

Exit codes: 0 verified; 1 verification failures; 2 infrastructure/schema.

Usage: summarize_campaign.py <campaign-parent> <pinned-expectations-sha256>
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPETITION_NAMES = ("campaign-r1", "campaign-r2", "campaign-r3")
CAMPAIGN_SCHEMA_REQUIRED = "comparative-expectations-v2.2"

# provenance fingerprint files that MUST be covered by every repetition's
# sources-manifest.txt (harness, overlays, oracle + self-tests, the
# expectations table and BOTH runners)
REQUIRED_FINGERPRINT_FILES = (
    "crates/aorva-ledger/tests/comparative.rs",
    "research/comparative/ablations/A1.sql",
    "research/comparative/ablations/A2.sql",
    "research/comparative/ablations/A3.sql",
    "research/comparative/ablations/A4.sql",
    "research/comparative/verify_results.py",
    "research/comparative/oracle_tests.py",
    "research/comparative/EXPECTED_OUTCOMES.json",
    "research/comparative/run_comparative.sh",
    "research/comparative/run_campaign.sh",
    "research/comparative/summarize_campaign.py",
)

# volatile record fields excluded from the cross-repetition measurement
# identity comparison (timing, environment identity, generated run ids)
# Review 46 (1): resource_inventory_before_after carries GENERATED fixture
# identities (aorva_cmp_<random>, aorva_it_*_<random>) that legitimately
# differ between repetitions; it is EXCLUDED from the cross-repetition
# comparison. Substantive measurements (accounting, receiver, receipts,
# journal, eligibility, disclosure) keep being compared, and the resource
# inventories, teardown evidence and residual resources are validated
# INDEPENDENTLY within each repetition (see the per-repetition checks).
VOLATILE_FIELDS = {"elapsed_ms", "runner_run_id", "environment",
                   "resource_inventory_before_after"}

REP_EVIDENCE_FILES = (
    "provenance-final.txt",
    "verification-report.json",
    "sources-manifest.txt",
    "applied-expectations-sha256.txt",
    "SHA256SUMS",
    "inventory-cluster-initial.txt",
    "inventory-cluster-baseline.txt",
    "inventory-cluster-final.txt",
    "new-residual-resources.txt",
    "bootstrap-created-resources.txt",
    "oracle.txt",
    "oracle-self-test.txt",
    "EXPECTED_OUTCOMES-applied.json",
)


def sha256_file(path: Path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: strip_volatile(v) for k, v in sorted(obj.items())
                if k not in VOLATILE_FIELDS}
    if isinstance(obj, list):
        return [strip_volatile(v) for v in obj]
    return obj


def parse_digest_file(path: Path):
    for line in path.read_text().splitlines():
        if line.startswith("applied_expectations_sha256="):
            return line.split("=", 1)[1].strip()
    return None


def main() -> int:
    parent_arg = sys.argv[1] if len(sys.argv) > 1 else ""
    pinned_digest = sys.argv[2] if len(sys.argv) > 2 else ""
    if not parent_arg or not pinned_digest:
        print(__doc__)
        return 2
    parent = Path(parent_arg)
    if not parent.is_absolute():
        parent = parent.resolve()
    if not parent.is_dir():
        print(f"campaign directory not found: {parent}")
        return 2

    failures: list[str] = []
    per_rep: dict[str, dict] = {}
    fingerprints: dict[str, dict[str, str]] = {}
    revisions: dict[str, str] = {}

    # ---- campaign manifest: pinning, revision, repetitions ----
    pinned_revision = None
    campaign_manifest = parent / "campaign-manifest.txt"
    if not campaign_manifest.exists():
        failures.append("missing campaign-manifest.txt")
    else:
        recorded = {}
        for line in campaign_manifest.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, _, v = line.partition("=")
                recorded[k.strip()] = v.strip()
        pinned_revision = recorded.get("revision")
        if recorded.get("repetitions") != "3":
            failures.append("campaign-manifest does not record exactly 3 repetitions")
        if [k for k in recorded if k.startswith("campaign-repetition-failed")]:
            failures.append("campaign-manifest records a FAILED repetition")
        if recorded.get("expectations_sha256") != pinned_digest:
            failures.append(
                f"campaign-manifest expectations digest {recorded.get('expectations_sha256')} "
                f"!= the pinned {pinned_digest}")

    # ---- exactly three repetition directories ----
    found = sorted(d.name for d in parent.iterdir()
                   if d.is_dir() and d.name.startswith("campaign-r"))
    if found != list(REPETITION_NAMES):
        failures.append(f"repetition directories {found} != exactly {list(REPETITION_NAMES)}")

    # ---- the pinned expectations file itself ----
    pinned_file = parent / "campaign-expectations.json"
    pinned_file_digest = sha256_file(pinned_file)
    if pinned_file_digest is None:
        failures.append("missing campaign-expectations.json (the pinned table)")
    elif pinned_file_digest != pinned_digest:
        failures.append(
            f"campaign-expectations.json digest {pinned_file_digest} != pinned {pinned_digest}")

    for rep in REPETITION_NAMES:
        d = parent / rep
        if not d.is_dir():
            failures.append(f"missing repetition directory {rep}")
            continue

        # -- provenance: revision, clean tree, recorded exits --
        prov = d / "provenance-final.txt"
        if not prov.exists():
            failures.append(f"{rep}: missing provenance-final.txt")
        else:
            fields = dict(line.split("=", 1)
                          for line in prov.read_text(errors="ignore").splitlines()
                          if "=" in line)
            revisions[rep] = fields.get("revision")
            if fields.get("overall_exit") != "0":
                failures.append(
                    f"{rep}: provenance overall_exit={fields.get('overall_exit')!r} != 0")
            if fields.get("oracle_exit") != "0":
                failures.append(
                    f"{rep}: provenance oracle_exit={fields.get('oracle_exit')!r} != 0")
            if fields.get("tree_dirty_files") != "0":
                failures.append(
                    f"{rep}: provenance records a DIRTY source tree "
                    f"(tree_dirty_files={fields.get('tree_dirty_files')!r})")
            if fields.get("mode") != "campaign":
                failures.append(f"{rep}: provenance mode={fields.get('mode')!r} != campaign")

        # -- applied expectations: hash the ACTUAL file, do not trust records --
        applied = d / "EXPECTED_OUTCOMES-applied.json"
        applied_digest = sha256_file(applied)
        if applied_digest is None:
            failures.append(f"{rep}: missing EXPECTED_OUTCOMES-applied.json")
        else:
            digest_file = d / "applied-expectations-sha256.txt"
            recorded_digest = parse_digest_file(digest_file) if digest_file.exists() else None
            if recorded_digest is None:
                failures.append(
                    f"{rep}: the recorded applied-expectations digest is missing "
                    "(applied-expectations-sha256.txt)")
            elif recorded_digest != applied_digest:
                failures.append(
                    f"{rep}: the RECORD applied-expectations digest {recorded_digest} does not "
                    f"match the ACTUAL applied file digest {applied_digest}")
            if applied_digest != pinned_digest:
                failures.append(
                    f"{rep}: the ACTUAL applied expectation digest {applied_digest} != "
                    f"the pinned {pinned_digest}")
            if pinned_file_digest is not None and applied_digest != pinned_file_digest:
                failures.append(f"{rep}: the applied table differs from the campaign file")
            try:
                applied_text = applied.read_text(errors="ignore")
                applied_doc = json.loads(applied_text)
                schema_top = applied_doc.get("schema")
                schema_meta = applied_doc.get("metadata", {}).get("schema")
            except Exception as exc:  # noqa: BLE001 - reported, not raised
                failures.append(f"{rep}: the applied expectation table is unreadable ({exc})")
            else:
                if schema_top != CAMPAIGN_SCHEMA_REQUIRED or \
                        schema_meta != CAMPAIGN_SCHEMA_REQUIRED:
                    failures.append(
                        f"{rep}: BOTH schema identifiers must be "
                        f"{CAMPAIGN_SCHEMA_REQUIRED} (found top-level {schema_top!r}, "
                        f"metadata {schema_meta!r})")

        # -- source fingerprints: coverage + identical across repetitions --
        manifest_file = d / "sources-manifest.txt"
        if not manifest_file.exists():
            failures.append(f"{rep}: missing sources-manifest.txt")
        else:
            fp: dict[str, str] = {}
            for line in manifest_file.read_text().splitlines():
                if "  " in line:
                    digest, _, name = line.strip().partition("  ")
                    fp[name.strip()] = digest
            missing = [name for name in REQUIRED_FINGERPRINT_FILES if name not in fp]
            if missing:
                failures.append(f"{rep}: the sources manifest does not cover {missing}")
            fingerprints[rep] = fp

        # -- per-repetition manifest coverage: EXACT (review 46 (3)) --
        # every archived file except the manifest itself appears exactly once
        # in the manifest; duplicate, missing and unexpected entries fail.
        sums = d / "SHA256SUMS"
        if not sums.exists():
            failures.append(f"{rep}: missing SHA256SUMS (finalisation evidence)")
        else:
            manifest_entries: list[str] = []
            seen_paths: dict[str, int] = {}
            bad: list[str] = []
            for line in sums.read_text().splitlines():
                if not line.strip():
                    continue
                try:
                    digest, name = line.strip().split("  ", 1)
                except ValueError:
                    bad.append(line)
                    continue
                manifest_entries.append(name)
                seen_paths[name.lstrip("./")] = seen_paths.get(name.lstrip("./"), 0) + 1
                actual = sha256_file(d / name)
                if actual is None:
                    bad.append(f"{name} (missing)")
                elif actual != digest:
                    bad.append(f"{name} (digest mismatch)")
            duplicates = sorted(k for k, n in seen_paths.items() if n > 1)
            if duplicates:
                bad.append(f"duplicate manifest entries: {duplicates[:4]}")
            on_disk = sorted(
                str(p.relative_to(d))
                for p in d.rglob("*")
                if p.is_file() and p.name != "SHA256SUMS")
            manifest_set = set(seen_paths)
            unexpected_entries = sorted(manifest_set - set(on_disk))
            if unexpected_entries:
                bad.append(f"manifest entries without files: {unexpected_entries[:4]}")
            missing_entries = sorted(set(on_disk) - manifest_set)
            if missing_entries:
                tail_m = f" (+{len(missing_entries) - 4} more)" if len(missing_entries) > 4 else ""
                bad.append(f"archived files NOT covered by the manifest: "
                           f"{missing_entries[:4]}{tail_m}")
            if bad:
                tail = f" (+{len(bad) - 6} more)" if len(bad) > 6 else ""
                failures.append(f"{rep}: manifest coverage/digest failures: {bad[:6]}{tail}")

        # -- oracle report + exactly 35 unique pairs (report AND disk) --
        report = d / "verification-report.json"
        if not report.exists():
            failures.append(f"{rep}: missing verification-report.json")
            continue
        data = json.loads(report.read_text())
        report_rows = [row for row in data.get("rows", [])
                       if row.get("pair") != "expectation-schema"]
        pairs_reported = sorted({row["pair"] for row in report_rows})
        if len(pairs_reported) != 35:
            failures.append(
                f"{rep}: the oracle report records {len(pairs_reported)} unique pairs != 35"
                + (f" ({pairs_reported[:4]}...)" if pairs_reported else ""))
        if len(report_rows) != 35:
            failures.append(
                f"{rep}: the oracle report carries {len(report_rows)} pair rows != 35 "
                "(a duplicated or missing pair)")
        if data.get("failures") != 0:
            failures.append(f"{rep}: the oracle report carries {data.get('failures')} failures")
        run_dirs = sorted((d / "runs").glob("*/*/run-*.json")) if (d / "runs").is_dir() else []
        disk_pairs = sorted(f"{p.parent.parent.name}/{p.parent.name}" for p in run_dirs)
        # the EXACT expected 5x7 matrix (review 46 (3))
        expected_matrix = sorted(f"{c}/{s}" for c in (
            "FULL", "A1", "A2", "A3", "A4") for s in (
            "C00a", "C00b", "C01", "C02", "C03", "C04", "C05"))
        if disk_pairs != expected_matrix:
            failures.append(
                f"{rep}: the run directories on disk are not the exact expected "
                f"35-pair matrix (delta: {sorted(set(disk_pairs) ^ set(expected_matrix))[:6]})")
        if disk_pairs != pairs_reported:
            failures.append(
                f"{rep}: the run directories on disk ({len(disk_pairs)} pairs) "
                f"do not match the reported pairs ({len(pairs_reported)})")
        # recorded test exit codes must be zero for EVERY pair
        for pair in pairs_reported:
            a, s_name = pair.split("/")
            code_file = d / "runs" / a / s_name / "test-exit-code.txt"
            if not code_file.exists() or code_file.read_text().strip() != "0":
                failures.append(f"{rep}: {pair}: the recorded test exit code is not zero")

        # -- teardown evidence re-read directly --
        teardowns = sorted((d / "runs").glob("*/*/teardown.json")) if (d / "runs").is_dir() else []
        if len(teardowns) != 35:
            failures.append(f"{rep}: teardown.json found for {len(teardowns)} pairs != 35")
        for td in teardowns:
            rec = json.loads(td.read_text())
            if rec.get("fixture_database_remaining") != 0 or \
                    rec.get("fixture_roles_remaining") != 0:
                failures.append(
                    f"{rep}: {td.parent.parent.name}/{td.parent.name}: teardown residuals "
                    f"databases={rec.get('fixture_database_remaining')} "
                    f"roles={rec.get('fixture_roles_remaining')}")

        # -- zero INDEPENDENTLY derived residual resources --
        fa, fb = d / "inventory-cluster-baseline.txt", d / "inventory-cluster-final.txt"
        if not fa.exists() or not fb.exists():
            failures.append(f"{rep}: missing baseline/final inventory evidence")
        else:
            additions = set(fb.read_text().splitlines()) - set(fa.read_text().splitlines())
            removals = set(fa.read_text().splitlines()) - set(fb.read_text().splitlines())
            fi = d / "inventory-cluster-initial.txt"
            if fi.exists():
                early = set(fi.read_text().splitlines()) - set(fa.read_text().splitlines())
                if early:
                    failures.append(
                        f"{rep}: pre-existing resources disappeared initial->baseline: "
                        f"{sorted(early)}")
            if additions:
                failures.append(
                    f"{rep}: DERIVED baseline->final additions are NONEMPTY: {sorted(additions)}")
            if removals:
                failures.append(f"{rep}: DERIVED baseline->final removals: {sorted(removals)}")

        per_rep[rep] = data

    # ---- revision consistency + campaign pin ----
    if len(set(revisions.values())) != 1 and len(revisions) == len(REPETITION_NAMES):
        failures.append(f"the producing revision differs across repetitions: {revisions}")
    if pinned_revision and revisions:
        differing = {r: v for r, v in revisions.items() if v != pinned_revision}
        if differing:
            failures.append(
                f"repetition revisions do not match the campaign-pinned revision "
                f"{pinned_revision}: {differing}")

    # ---- fingerprint identity across repetitions ----
    if len(fingerprints) == len(REPETITION_NAMES):
        for name in REQUIRED_FINGERPRINT_FILES:
            digests = {rep: fingerprints[rep].get(name) for rep in REPETITION_NAMES}
            if len(set(digests.values())) != 1 or None in digests.values():
                failures.append(
                    f"source fingerprint for {name} differs/missing across repetitions: "
                    f"{digests}")
        # the ACTUAL archived copies must exist and match the recorded
        # fingerprints (review 46 (3): the bundle is REQUIRED, not optional)
        for rep in REPETITION_NAMES:
            sources_dir = parent / rep / "sources"
            if not sources_dir.is_dir():
                failures.append(f"{rep}: the archived sources/ bundle is missing")
                continue
            for path in sorted(sources_dir.iterdir()):
                if not path.is_file():
                    continue
                digest = sha256_file(path)
                recorded_name = next((name for name in fingerprints.get(rep, {})
                                      if Path(name).name == path.name), None)
                if recorded_name and digest != fingerprints[rep][recorded_name]:
                    failures.append(
                        f"{rep}: archived sources copy {path.name} differs from the "
                        "recorded fingerprint")

    # ---- cross-repetition determinism of the ACTUAL measured records ----
    if len([r for r in REPETITION_NAMES if r in per_rep]) == len(REPETITION_NAMES):
        canonical: dict[str, dict[str, str]] = {}
        for rep in REPETITION_NAMES:
            recs = {}
            for rf in sorted((parent / rep / "runs").glob("*/*/run-*.json")):
                recs[f"{rf.parent.parent.name}/{rf.parent.name}"] = \
                    strip_volatile(json.loads(rf.read_text()))
            canonical[rep] = recs
        key_sets = {tuple(sorted(recs)) for recs in canonical.values()}
        if len(key_sets) != 1:
            failures.append(
                "the per-pair record sets differ across repetitions "
                f"({[len(recs) for recs in canonical.values()]})")
        else:
            for pair in sorted(next(iter(canonical.values()))):
                bodies = {json.dumps(canonical[rep][pair], sort_keys=True)
                          for rep in REPETITION_NAMES}
                if len(bodies) != 1:
                    failures.append(
                        f"{pair}: the measured record differs across repetitions "
                        "(volatile timing/generated identifiers excluded; the actual "
                        "measurements must be identical)")

    summary = {
        "verifier": "summarize_campaign.py (cross-repetition summary, review 44 H03)",
        "repetitions": [r for r in REPETITION_NAMES if r in per_rep],
        "pinned_expectations_sha256": pinned_digest,
        "pinned_revision": pinned_revision,
        "failures": failures,
        "interpretation_note": (
            "identical outcomes across repetitions are evidence of "
            "REPEATABILITY, not independent statistical samples; no "
            "performance or variance claim is derived"),
    }
    out = parent / "campaign-summary.json"
    out.write_text(json.dumps(summary, indent=1, sort_keys=True))

    # ---- campaign-level evidence manifest: all repetition evidence AND the
    # summary files (written AFTER the summary so it covers it) ----
    evidence: list[Path] = [
        parent / "campaign-manifest.txt",
        parent / "campaign-expectations.json",
        parent / "campaign-summary.json",
    ]
    for rep in REPETITION_NAMES:
        d = parent / rep
        evidence.extend(d / name for name in REP_EVIDENCE_FILES)
    lines = []
    for f in evidence:
        digest = sha256_file(f)
        rel = f.relative_to(parent)
        lines.append(f"{digest}  {rel}" if digest else f"MISSING  {rel}")
    (parent / "campaign-evidence-manifest.txt").write_text("\n".join(lines) + "\n")

    print(json.dumps({"failures": len(failures), "report": str(out)}, indent=1))
    for f in failures:
        print(f"  FAILURE: {f}")
    print(f"campaign summary: {out}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
