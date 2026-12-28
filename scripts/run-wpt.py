#!/usr/bin/env python3
"""Run Web Platform Tests (WPT) against the Astralis browser binary.

Wraps Servo's vendored WPT harness (`./servo/mach test-wpt --bin <astralis>`)
so Astralis can execute either a fast curated set of core web specifications,
specific test paths, or Servo's entire enabled WPT suite (`--all`).
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

CURATED_SUITES: list[str] = [
    "url/",
    "encoding/",
    "streams/",
    "dom/nodes/",
    "fetch/api/basic/",
    "webstorage/",
    "cookies/",
    "cors/",
    "WebCryptoAPI/",
    "css/css-flexbox/",
    "css/css-grid/",
    "xhr/",
    "websockets/",
    "wasm/",
    "webdriver/tests/classic/",
]

PROFILE_SEARCH_ORDER: tuple[str, ...] = (
    "release",
    "checked-release",
    "production",
    "debug",
)


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def binary_filename() -> str:
    return "astralis.exe" if sys.platform == "win32" else "astralis"


def find_astralis_binary(root: Path, explicit_bin: str | None, profile: str | None) -> Path:
    """Locate the compiled Astralis executable and return its absolute path."""
    if explicit_bin:
        candidate = Path(explicit_bin).expanduser().resolve()
        if not candidate.is_file():
            raise FileNotFoundError(
                f"Astralis binary not found at '{candidate}'.\n"
                "Build it first with: cargo build --release -p astralis-browser"
            )
        return candidate

    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).expanduser().resolve()
    profiles = (profile,) if profile else PROFILE_SEARCH_ORDER
    bin_name = binary_filename()

    checked: list[Path] = []
    for prof in profiles:
        candidate = target_dir / prof / bin_name
        checked.append(candidate)
        if candidate.is_file():
            return candidate

    searched = "\n  - ".join(str(p) for p in checked)
    raise FileNotFoundError(
        "Could not locate a compiled Astralis binary. Checked:\n"
        f"  - {searched}\n"
        "Build Astralis first (e.g. `cargo build --release -p astralis-browser`) "
        "or pass `--bin <path/to/astralis>`."
    )


def validate_servo_wpt(servo_dir: Path) -> Path:
    """Verify the Servo submodule and its mach/WPT harness are present."""
    mach_path = servo_dir / "mach"
    wpt_tests_dir = servo_dir / "tests" / "wpt" / "tests"

    if not mach_path.is_file():
        raise FileNotFoundError(
            f"Servo's `mach` runner was not found at '{mach_path}'.\n"
            "Initialize the Servo submodule with: git submodule update --init --recursive"
        )
    if not wpt_tests_dir.is_dir():
        raise FileNotFoundError(
            f"Servo's WPT test suite directory was not found at '{wpt_tests_dir}'.\n"
            "Ensure the Servo submodule is fully checked out."
        )
    return mach_path


def resolve_abs_log_path(raw_path: str) -> str:
    """Resolve log output paths relative to caller's CWD before changing cwd to servo/."""
    resolved = Path(raw_path).expanduser().resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return str(resolved)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run-wpt.py",
        description=(
            "Run Web Platform Tests (WPT) against Astralis via Servo's "
            "`./servo/mach test-wpt --bin <astralis>` harness."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 scripts/run-wpt.py                         # Run curated core web-spec suites\n"
            "  python3 scripts/run-wpt.py url/ cookies/           # Run specific WPT directories/files\n"
            "  python3 scripts/run-wpt.py --all --total-chunks 10 --this-chunk 1\n"
            "  python3 scripts/run-wpt.py --bin target/release/astralis --processes 4 fetch/api/basic/\n"
            "  python3 scripts/run-wpt.py --list-curated          # Print curated WPT suite list\n"
        ),
    )

    parser.add_argument(
        "--bin",
        dest="binary",
        default=None,
        help="Path to the built Astralis binary (auto-detected under target/ if omitted).",
    )
    parser.add_argument(
        "--profile",
        choices=PROFILE_SEARCH_ORDER,
        default=None,
        help="Cargo build profile to check when auto-locating the Astralis binary.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run Servo's full enabled WPT suite (all suites enabled in servo/tests/wpt/include.ini).",
    )
    parser.add_argument(
        "--list-curated",
        action="store_true",
        help="Print the curated WPT suite directories and exit.",
    )
    parser.add_argument(
        "--processes",
        type=int,
        default=None,
        help="Number of parallel WPT worker processes (defaults to CPU count in mach).",
    )
    parser.add_argument(
        "--timeout-multiplier",
        type=float,
        default=None,
        help="Timeout multiplier forwarded to wptrunner (e.g. 2 for CI).",
    )
    parser.add_argument(
        "--total-chunks",
        type=int,
        default=None,
        help="Total number of WPT chunks for sharded CI runs.",
    )
    parser.add_argument(
        "--this-chunk",
        type=int,
        default=None,
        help="1-based chunk index to execute (requires --total-chunks).",
    )
    parser.add_argument(
        "--chunk-type",
        default="id_hash",
        help="Chunking strategy when sharding (default: id_hash).",
    )
    parser.add_argument(
        "-M",
        "--multiprocess",
        action="store_true",
        help="Run Astralis with Servo multiprocess mode (-M).",
    )
    parser.add_argument(
        "--no-headless",
        action="store_true",
        help="Disable headless mode and display browser windows during WPT runs.",
    )
    parser.add_argument(
        "--log-raw",
        default=None,
        help="Write raw mozlog output to PATH.",
    )
    parser.add_argument(
        "--log-wptreport",
        default=None,
        help="Write JSON WPT report to PATH.",
    )
    parser.add_argument(
        "--log-raw-stable-unexpected",
        default=None,
        help="Write stable unexpected results log to PATH.",
    )
    parser.add_argument(
        "--always-succeed",
        action="store_true",
        help="Forward --always-succeed to `./mach test-wpt`.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the resolved `./mach test-wpt` command and exit without executing it.",
    )
    parser.add_argument(
        "tests",
        nargs="*",
        help=(
            "Optional custom WPT paths relative to servo/tests/wpt/tests/ "
            "(defaults to the curated core web-spec suite unless --all is set)."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args, extra_mach_args = parser.parse_known_args(argv)

    if args.list_curated:
        for suite in CURATED_SUITES:
            print(suite)
        return 0

    if (args.this_chunk is not None) ^ (args.total_chunks is not None):
        parser.error("--this-chunk and --total-chunks must be provided together.")

    if args.all and args.tests:
        parser.error("Cannot pass explicit test paths together with --all.")

    root = repo_root()
    servo_dir = root / "servo"

    try:
        mach_path = validate_servo_wpt(servo_dir)
        astralis_bin = find_astralis_binary(root, args.binary, args.profile)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not args.dry_run and shutil.which("uv") is None:
        print(
            "error: `uv` was not found on PATH (required by `./servo/mach`).\n"
            "Install uv from https://docs.astral.sh/uv/getting-started/installation/",
            file=sys.stderr,
        )
        return 2

    if sys.platform == "win32":
        cmd: list[str] = ["uv", "run", "--frozen", "python", str(mach_path), "test-wpt"]
    else:
        cmd = [str(mach_path), "test-wpt"]

    cmd.extend(["--bin", str(astralis_bin)])

    if args.multiprocess:
        cmd.append("--multiprocess")
    if args.no_headless:
        cmd.append("--no-headless")
    if args.processes is not None:
        cmd.extend(["--processes", str(args.processes)])
    if args.timeout_multiplier is not None:
        cmd.extend(["--timeout-multiplier", str(args.timeout_multiplier)])
    if args.total_chunks is not None:
        cmd.extend(
            [
                "--total-chunks",
                str(args.total_chunks),
                "--this-chunk",
                str(args.this_chunk),
                "--chunk-type",
                args.chunk_type,
            ]
        )
    if args.log_raw:
        cmd.extend(["--log-raw", resolve_abs_log_path(args.log_raw)])
    if args.log_wptreport:
        cmd.extend(["--log-wptreport", resolve_abs_log_path(args.log_wptreport)])
    if args.log_raw_stable_unexpected:
        cmd.extend(
            [
                "--log-raw-stable-unexpected",
                resolve_abs_log_path(args.log_raw_stable_unexpected),
            ]
        )
    if args.always_succeed:
        cmd.append("--always-succeed")

    if extra_mach_args:
        if extra_mach_args[0] == "--":
            extra_mach_args = extra_mach_args[1:]
        cmd.extend(extra_mach_args)

    if not args.all:
        selected_tests = args.tests if args.tests else CURATED_SUITES
        cmd.extend(selected_tests)

    print(f"[astralis-wpt] binary : {astralis_bin}")
    print(f"[astralis-wpt] cwd    : {servo_dir}")
    print(f"[astralis-wpt] suite  : {'ALL (include.ini)' if args.all else ' '.join(args.tests or CURATED_SUITES)}")
    print(f"[astralis-wpt] command: {' '.join(cmd)}")

    if args.dry_run:
        return 0

    env = os.environ.copy()
    env.setdefault("RUST_BACKTRACE", "1")

    try:
        completed = subprocess.run(cmd, cwd=servo_dir, env=env, check=False)
        return completed.returncode
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
