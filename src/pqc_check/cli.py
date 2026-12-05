"""pqc-check command line: doctor / up / test / matrix / report / down / destroy."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys

from . import report as report_mod
from .matrix import load_matrix, MatrixError
from .policy import load_policy, PolicyError
from .runner import run_matrix

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = ROOT / "docker" / "compose.yml"
MATRIX_FILE = ROOT / "matrix" / "matrix.json"
POLICIES_DIR = ROOT / "policies"
REPORTS_DIR = ROOT / "reports"
SCHEMA_FILE = ROOT / "schemas" / "result-summary.schema.json"

DESTROY_CONFIRMATION = "destroy pqc-interop-lab"


def _compose(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), *args],
        capture_output=True, text=True)


def _check(label: str, ok: bool, detail: str) -> bool:
    mark = "ok" if ok else "MISSING"
    print(f"  [{mark:7s}] {label}: {detail}")
    return ok


def cmd_doctor(_args) -> int:
    print("pqc-check doctor: environment checks")
    healthy = True

    docker = shutil.which("docker")
    if docker:
        version = subprocess.run(["docker", "version", "--format",
                                  "{{.Server.Version}}"],
                                 capture_output=True, text=True)
        healthy &= _check("docker", version.returncode == 0,
                          f"server {version.stdout.strip() or 'unreachable'}")
    else:
        healthy &= _check("docker", False, "not on PATH")

    compose = _compose("version")
    healthy &= _check("docker compose", compose.returncode == 0,
                      compose.stdout.strip().splitlines()[0]
                      if compose.returncode == 0 else "unavailable")

    healthy &= _check("python", sys.version_info >= (3, 11),
                      platform.python_version())

    try:
        import importlib.metadata
        import jsonschema  # noqa: F401
        healthy &= _check("jsonschema", True,
                          importlib.metadata.version("jsonschema"))
    except ImportError:
        healthy &= _check("jsonschema", False, "pip install jsonschema")

    try:
        matrix = load_matrix(MATRIX_FILE)
        healthy &= _check("matrix", True,
                          f"{len(matrix.cases)} cases ({matrix.name})")
    except MatrixError as error:
        healthy &= _check("matrix", False, str(error))

    try:
        policies = [load_policy(path)
                    for path in sorted(POLICIES_DIR.glob("*.json"))]
        healthy &= _check("policies", bool(policies),
                          f"{len(policies)} documents valid")
    except PolicyError as error:
        healthy &= _check("policies", False, str(error))

    healthy &= _check("schema", SCHEMA_FILE.exists(), str(SCHEMA_FILE))

    images = subprocess.run(
        ["docker", "images", "--format", "{{.Repository}}"],
        capture_output=True, text=True)
    present = set(images.stdout.split())
    for image in ("pqc-interop-lab-nginx", "pqc-interop-lab-apache",
                  "pqc-interop-lab-sshd", "pqc-interop-lab-client-u2604",
                  "pqc-interop-lab-client-u2204",
                  "pqc-interop-lab-capture"):
        healthy &= _check(f"image {image}", image in present,
                          "built" if image in present else "run: make up")

    print("doctor: " + ("all checks passed" if healthy else "FAILURES above"))
    return 0 if healthy else 1


def cmd_up(_args) -> int:
    result = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE),
         "up", "-d", "--build", "--wait"])
    if result.returncode != 0:
        return result.returncode
    # The capture sidecar sits behind a compose profile, so a plain
    # `up` does not build it. Build it here so `matrix` can capture.
    build = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE),
         "--profile", "capture", "build", "capture"])
    if build.returncode != 0:
        return build.returncode
    return subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "ps"]).returncode


def cmd_test(_args) -> int:
    return subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
        cwd=ROOT, env={"PYTHONPATH": str(ROOT / "src"),
                       **__import__("os").environ}).returncode


def cmd_matrix(args) -> int:
    run_id = args.run_id or datetime.now(timezone.utc).strftime(
        "run-%Y%m%dT%H%M%SZ")
    try:
        run_dir = run_matrix(MATRIX_FILE, POLICIES_DIR, REPORTS_DIR, run_id,
                             capture_enabled=not getattr(args, "no_capture",
                                                         False))
    except (MatrixError, PolicyError) as error:
        print(f"matrix aborted: {error}", file=sys.stderr)
        return 1
    print(f"matrix complete: {run_dir}")
    _write_bundle(run_dir)
    _print_summary(run_dir)
    return 0


def _write_bundle(run_dir: Path) -> None:
    report = json.loads((run_dir / "results.json").read_text())
    report_mod.validate_report(report, SCHEMA_FILE)
    for path in report_mod.write_reports(report, run_dir):
        print(f"  wrote {path}")


def _print_summary(run_dir: Path) -> None:
    report = json.loads((run_dir / "results.json").read_text())
    print(f"run {report['run_id']}: {report_mod.summary_line(report['summary'])}")
    for row in report["results"]:
        kex = row["key_exchange"] or "-"
        print(f"  {row['status']:<12} {row['case_id']:<45} kex={kex}")


def cmd_report(args) -> int:
    run_dir = Path(args.run_dir) if args.run_dir else _latest_run()
    if run_dir is None or not (run_dir / "results.json").exists():
        print("no report run found; run: make matrix", file=sys.stderr)
        return 1
    report = json.loads((run_dir / "results.json").read_text())
    report_mod.validate_report(report, SCHEMA_FILE)
    _write_bundle(run_dir)
    _print_summary(run_dir)

    previous = _previous_run(run_dir)
    if previous and (previous / "results.json").exists():
        old = json.loads((previous / "results.json").read_text())
        old_digest = report_mod.semantic_digest(old)
        new_digest = report_mod.semantic_digest(report)
        verdict = "REPRODUCIBLE" if old_digest == new_digest else "DIFFERS"
        print(f"repeatability vs {previous.name}: {verdict}")
    return 0


def _runs() -> list[Path]:
    if not REPORTS_DIR.exists():
        return []
    return sorted(path for path in REPORTS_DIR.iterdir()
                  if path.is_dir() and (path / "results.json").exists())


def _latest_run() -> Path | None:
    runs = _runs()
    return runs[-1] if runs else None


def _previous_run(current: Path) -> Path | None:
    runs = _runs()
    earlier = [path for path in runs if path != current]
    return earlier[-1] if earlier else None


def cmd_validate(args) -> int:
    report = json.loads(Path(args.results).read_text())
    try:
        report_mod.validate_report(report, SCHEMA_FILE)
    except report_mod.ReportError as error:
        print(f"INVALID: {error}", file=sys.stderr)
        return 1
    print(f"valid against {SCHEMA_FILE.name}: {args.results}")
    return 0


def cmd_down(_args) -> int:
    return _compose("stop").returncode


def cmd_destroy(args) -> int:
    confirmation = args.confirm
    if confirmation is None:
        print("This removes all lab containers, the network and the PKI "
              "volume. Reports on the host are kept.")
        confirmation = input(
            f"Type '{DESTROY_CONFIRMATION}' to proceed: ").strip()
    if confirmation != DESTROY_CONFIRMATION:
        print("refused: confirmation phrase did not match "
              f"'{DESTROY_CONFIRMATION}'", file=sys.stderr)
        return 1
    result = _compose("down", "-v", "--remove-orphans")
    print("destroyed lab containers, network and pki volume; "
          "host-side reports/ kept")
    return result.returncode


def cmd_e2e(_args) -> int:
    for step in (cmd_doctor, cmd_up, cmd_test, cmd_matrix, cmd_report):
        code = step(argparse.Namespace(run_id=None, run_dir=None))
        if code != 0:
            print(f"e2e aborted: {step.__name__} exited {code}", file=sys.stderr)
            return code
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-check",
        description="PQC interoperability lab runner (local docker targets)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor", help="check environment prerequisites")
    sub.add_parser("up", help="build and start the lab")
    sub.add_parser("test", help="run the unit test suite")
    matrix = sub.add_parser("matrix", help="run the test matrix")
    matrix.add_argument("--run-id", default=None)
    matrix.add_argument("--no-capture", action="store_true",
                        help="skip per-case packet capture")
    report = sub.add_parser("report", help="validate and render latest run")
    report.add_argument("--run-dir", default=None)
    validate = sub.add_parser("validate", help="validate a results.json")
    validate.add_argument("results")
    sub.add_parser("down", help="stop the lab (keep volumes)")
    destroy = sub.add_parser("destroy", help="remove lab containers and volumes")
    destroy.add_argument("--confirm", default=None,
                         help=f"must equal '{DESTROY_CONFIRMATION}'")
    sub.add_parser("e2e", help="doctor, up, test, matrix, report")
    return parser


COMMANDS = {
    "doctor": cmd_doctor,
    "up": cmd_up,
    "test": cmd_test,
    "matrix": cmd_matrix,
    "report": cmd_report,
    "validate": cmd_validate,
    "down": cmd_down,
    "destroy": cmd_destroy,
    "e2e": cmd_e2e,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return COMMANDS[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
