"""Wire-level conformance fixtures for Unified COC/JF-10 schema artifact 1.2.17.

Existing 1.2.17 coverage asserts *properties of the schema document* (``$defs``
contents, ``required`` lists) and *reference-semantics behaviour* (hand-built
Python dicts passed to ``runtime_reference/*_1_2_17.py``).  Neither layer proves
that a real wire document can satisfy the artifact: a branch can carry a
``required`` list that no instance can ever meet and every schema-shape
assertion still passes.

This suite closes that hole.  Each fixture in ``fixtures/valid/`` is a complete
envelope for exactly one ``message_type``; the test asserts that Draft 2020-12
validation accepts it and that exactly one ``oneOf`` branch matches, so a
branch that has become uninhabitable fails loudly.  ``fixtures/invalid/`` holds
single-mutation documents together with the error the artifact must produce.

Errata history pinned here:
  errata/1.2.17-errata-01-owner-snapshot-i-inventory-epoch-alias.md
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCHEMA_PATH = ROOT / "schemas" / "bmcp.coc-jf10-unified-1.2.17.schema.json"
EXPECTED_PATH = HERE / "fixtures" / "expected.json"

# ``format: date-time`` is annotation-only unless the optional rfc3339-validator
# dependency is importable, so conformance cannot assert date-time well-formedness
# with the locked test dependencies.  Recording the gap here keeps it visible: if a
# future dependency makes one of these enforceable, the test below fails and a
# fixture must be added rather than the assertion silently staying unenforced.
DOCUMENTED_UNENFORCED_FORMATS = {"date-time"}

SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
EXPECTED = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))

FORMAT_CHECKER = Draft202012Validator.FORMAT_CHECKER
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FORMAT_CHECKER)


def branch_message_type(branch: dict) -> str | None:
    for clause in branch.get("allOf", []):
        value = clause.get("properties", {}).get("message_type", {}).get("const")
        if value:
            return value
    return None


BRANCHES = {branch_message_type(b): b for b in SCHEMA["oneOf"]}
BRANCH_VALIDATORS = {}
for _mt, _branch in BRANCHES.items():
    _single = dict(SCHEMA)
    _single["oneOf"] = [_branch]
    BRANCH_VALIDATORS[_mt] = Draft202012Validator(_single, format_checker=FORMAT_CHECKER)


def flatten(errors):
    for error in errors:
        yield error
        yield from flatten(error.context)


def read_fixture(kind: str, name: str) -> dict:
    return json.loads((HERE / "fixtures" / kind / name).read_text(encoding="utf-8"))


class UnifiedManifest1217WireFixtureTests(unittest.TestCase):
    def test_01_fixture_index_matches_files_on_disk(self):
        for kind in ("valid", "invalid"):
            on_disk = {p.name for p in (HERE / "fixtures" / kind).glob("*.json")}
            self.assertEqual(on_disk, set(EXPECTED[kind]), msg=kind)

    def test_02_every_message_type_has_a_satisfiable_envelope(self):
        covered = set(EXPECTED["valid"].values())
        self.assertEqual(covered, set(BRANCHES),
                         "every oneOf branch must be inhabited by a fixture")

    def test_03_valid_fixtures_satisfy_the_artifact(self):
        for name, message_type in sorted(EXPECTED["valid"].items()):
            with self.subTest(fixture=name):
                document = read_fixture("valid", name)
                self.assertEqual(document["message_type"], message_type)
                self.assertEqual(
                    [e.message for e in VALIDATOR.iter_errors(document)], [],
                    "fixture must satisfy the whole artifact",
                )

    def test_04_valid_fixture_matches_exactly_one_branch(self):
        for name, message_type in sorted(EXPECTED["valid"].items()):
            with self.subTest(fixture=name):
                document = read_fixture("valid", name)
                matched = [mt for mt, v in BRANCH_VALIDATORS.items() if v.is_valid(document)]
                self.assertEqual(matched, [message_type])

    def test_05_invalid_fixtures_are_rejected_for_the_documented_reason(self):
        for name, expectation in sorted(EXPECTED["invalid"].items()):
            with self.subTest(fixture=name):
                document = read_fixture("invalid", name)
                self.assertFalse(VALIDATOR.is_valid(document),
                                 "negative fixture must be rejected")
                wanted = (expectation["keyword"], list(expectation["pointer"]))
                hits = [
                    e for e in flatten(VALIDATOR.iter_errors(document))
                    if (e.validator, list(e.absolute_path)) == wanted
                    and expectation.get("message_contains", "") in e.message
                ]
                self.assertTrue(hits, "expected %s at %s, saw %s" % (
                    wanted[0], wanted[1],
                    sorted({(e.validator, tuple(e.absolute_path))
                            for e in flatten(VALIDATOR.iter_errors(document))}),
                ))

    def test_06_owner_snapshot_i_rejects_the_legacy_inventory_epoch_alias(self):
        # Errata 1.2.17-01: 1.2.16 renamed inventory_epoch_ref to
        # producer_domain_inventory_epoch_ref; 1.2.17 regressed the ownerSnapshot
        # binding back to the legacy alias, which made every I snapshot unsatisfiable.
        document = read_fixture("invalid", "neg_i_snapshot_legacy_inventory_alias.json")
        high_waters = document["owner_snapshots"]["I"]["owner_specific_high_waters"]
        self.assertIn("inventory_epoch_ref", high_waters)
        self.assertNotIn("producer_domain_inventory_epoch_ref", high_waters)
        self.assertFalse(VALIDATOR.is_valid(document))

    def test_07_declared_formats_are_enforced_or_documented(self):
        declared = set()

        def walk(node):
            if isinstance(node, dict):
                fmt = node.get("format")
                if isinstance(fmt, str):
                    declared.add(fmt)
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        walk(SCHEMA)
        unchecked = {fmt for fmt in declared if fmt not in FORMAT_CHECKER.checkers}
        self.assertEqual(
            unchecked, DOCUMENTED_UNENFORCED_FORMATS & unchecked,
            "a declared format lost enforcement or a new unenforced format appeared",
        )

    def test_08_artifact_revision_is_pinned(self):
        self.assertEqual(EXPECTED["artifact_revision"], "1.2.17")
        self.assertEqual(SCHEMA["$id"].rsplit("/", 1)[-1], "1.2.17")
        for name, message_type in EXPECTED["valid"].items():
            document = read_fixture("valid", name)
            self.assertEqual(document["schema_artifact_revision"], "1.2.17")
            self.assertEqual(document["message_type"], message_type)


if __name__ == "__main__":
    unittest.main(verbosity=2)
