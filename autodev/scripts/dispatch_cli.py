from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
import verify_dispatch_contract as vdc
ValidationReport = vdc.ValidationReport
validate_envelope_data = vdc.validate_envelope_data
validate_evidence_data = vdc.validate_evidence_data
self_check_templates = vdc.self_check_templates
_load_json_file = vdc._load_json_file

def validate_envelope_file(path: Path) -> ValidationReport:
    report = ValidationReport(target=str(path))
    data = _load_json_file(path, report)
    if data is None:
        return report
    return validate_envelope_data(data, source=str(path))


def validate_evidence_file(path: Path, envelope_path: Path | None = None, repo_root: Path | None = None, base_sha: str | None = None, head_sha: str | None = None, require_provenance_mac: bool = False, hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY", allow_unsigned_local: bool = False) -> ValidationReport:
    report = ValidationReport(target=str(path))
    evidence_data = _load_json_file(path, report)
    if evidence_data is None:
        return report

    envelope_data: dict[str, Any] | None = None
    if envelope_path is not None:
        env_report = ValidationReport(target=str(envelope_path))
        envelope_data = _load_json_file(envelope_path, env_report)
        if not env_report.ok:
            report.errors.extend(env_report.errors)
            return report
        env_validation = validate_envelope_data(envelope_data, source=str(envelope_path))
        if not env_validation.ok:
            report.errors.extend(env_validation.errors)
            return report

    return validate_evidence_data(evidence_data, envelope=envelope_data, source=str(path), repo_root=repo_root, base_sha=base_sha, head_sha=head_sha, require_provenance_mac=require_provenance_mac, hmac_key_env=hmac_key_env, allow_unsigned_local=allow_unsigned_local)


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fail-Closed validator for AutoDev Dispatch Envelopes, Delivery Evidence, and Prompt Templates."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=_default_repo_root(),
        help="Repository root containing autodev/ (default: auto-detected).",
    )
    parser.add_argument(
        "--self-check-templates",
        action="store_true",
        help="Validate all 4 prompt templates and both schema files.",
    )
    parser.add_argument(
        "--validate-envelope",
        type=Path,
        default=None,
        help="Path to a dispatch envelope JSON file to validate.",
    )
    parser.add_argument(
        "--validate-evidence",
        type=Path,
        default=None,
        help="Path to a delivery evidence JSON file to validate.",
    )
    parser.add_argument(
        "--envelope",
        type=Path,
        default=None,
        help="Optional companion dispatch envelope JSON for cross-validating delivery evidence.",
    )
    parser.add_argument("--base-sha", default=None, help="Git base SHA for evidence provenance binding")
    parser.add_argument("--head-sha", default=None, help="Git head SHA for evidence provenance binding")
    parser.add_argument("--require-provenance-mac", action="store_true", help="Compatibility flag; trusted_runner HMAC is always required by default")
    parser.add_argument("--allow-unsigned-local", action="store_true", help="Explicitly allow manual/local_draft/unsigned_* evidence for offline local debugging; never accepts unsealed_execution")
    parser.add_argument("--hmac-key-env", default="AUTODEV_EVIDENCE_HMAC_KEY", help="Environment variable containing the HMAC key")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit validation report as JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not args.self_check_templates and args.validate_envelope is None and args.validate_evidence is None:
        parser.error("At least one of --self-check-templates, --validate-envelope, or --validate-evidence is required.")

    reports: list[ValidationReport] = []

    if args.self_check_templates:
        reports.append(self_check_templates(args.repo_root))

    if args.validate_envelope is not None:
        reports.append(validate_envelope_file(args.validate_envelope))

    if args.validate_evidence is not None:
        companion_envelope = args.envelope or args.validate_envelope
        reports.append(validate_evidence_file(args.validate_evidence, envelope_path=companion_envelope, repo_root=args.repo_root if args.base_sha or args.head_sha else None, base_sha=args.base_sha, head_sha=args.head_sha, require_provenance_mac=args.require_provenance_mac, hmac_key_env=args.hmac_key_env, allow_unsigned_local=args.allow_unsigned_local))

    all_ok = all(r.ok for r in reports)

    if args.json_output:
        payload = {"ok": all_ok, "reports": [r.to_dict() for r in reports]}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for rep in reports:
            status = "PASS" if rep.ok else "FAIL"
            print(f"[{status}] {rep.target} (checked={len(rep.checked_items)}, errors={len(rep.errors)})")
            for err in rep.errors:
                print(f"  - {err}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
