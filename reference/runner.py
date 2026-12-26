"""Offline unpipe snapshot tests. Only the explicit refresh command downloads data."""

import argparse
from datetime import datetime, timezone
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CARGO_ROOT = HERE.parent
LIMIT = 1024 * 1024

MANIFEST = HERE / "manifest.json"
URLS = HERE / "urls.json"
INSTALL_SCRIPTS = HERE / "install-scripts"
SNAPSHOTS = HERE / "snapshots"
CARGO_TARGET = CARGO_ROOT / Path(os.environ.get("CARGO_TARGET_DIR", "target"))
UNPIPE_REPORTS = CARGO_TARGET / "unpipe-reports"
PLATFORMS = ("darwin-arm64", "linux-x86", "linux-x86_64", "linux-aarch64")


def platform_name(value):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_]{0,63}-[a-z0-9][a-z0-9_]{0,63}", value):
        raise argparse.ArgumentTypeError("expected os-arch, e.g. linux-x86_64")
    return value


def sources():
    urls = json.loads(URLS.read_text(encoding="utf-8"))
    return dict(sorted(urls.items()))

def validate(name, data):
    if len(data) > LIMIT or not data.startswith(b"#!") or b"\0" in data:
        raise ValueError(f"{name}: expected a UTF-8 installer with a shebang, at most 1 MiB")
    data.decode("utf-8")
    return hashlib.sha256(data).hexdigest()


def record(name, url, data):
    return {
        "url": url,
        "sha256": validate(name, data),
        "updated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
    Path(f.name).chmod(0o644)
    os.replace(f.name, path)


def refresh(urls):
    # Validate the entire batch before replacing any pinned input.
    batch, records = {}, {}
    for name, url in urls.items():
        print(f"Fetching {name}", flush=True)
        data = subprocess.run(
            ["curl", "-q", "--fail", "--silent", "--show-error", "--location",
             "--proto", "=https", "--proto-redir", "=https", "--max-time", "60",
             "--max-filesize", str(LIMIT), "--", url],
            check=True, stdout=subprocess.PIPE,
        ).stdout
        records[name] = record(name, url, data)
        batch[name] = data
    for name, data in batch.items():
        save(INSTALL_SCRIPTS / f"{name}-install.sh", data)
    save(MANIFEST, (json.dumps(records, indent=2) + "\n").encode())


def verified_inputs(urls):
    records = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if records.keys() != urls.keys():
        raise ValueError("manifest.json and urls.json disagree; review sources and refresh")
    for name, url in urls.items():
        path = INSTALL_SCRIPTS / f"{name}-install.sh"
        data = path.read_bytes()
        entry = records[name]
        if datetime.fromisoformat(entry["updated_utc"]).tzinfo != timezone.utc:
            raise ValueError(f"{path.name}: expected a UTC update time")
        if entry["url"] != url or entry["sha256"] != validate(name, data):
            raise ValueError(f"{path.name}: URL or SHA-256 mismatch; inspect git diff")
        yield name, data


def review(binary, data, work, platform):
    system, arch = platform.split("-")
    result = subprocess.run(
        [binary, "--inventory", "--os", system, "--arch", arch, "-"], input=data, stdout=subprocess.PIPE,
        cwd=work, env={"HOME": work, "PATH": "", "NO_COLOR": "1", "LC_ALL": "C"},
        check=True, timeout=60,
    )
    # Never accept a native report under a different platform label.
    report = "\n".join(line.rstrip() for line in result.stdout.decode().split("\n"))
    host = re.search(r"^  Host +([a-z0-9_]+)/([a-z0-9_]+)$", report, re.M)
    if not host or not re.search(r"^  Risk +\S+", report, re.M):
        raise ValueError("unrecognized unpipe output; inspect the report header")
    if host.groups() != (system, arch):
        raise ValueError(f"expected {platform}, got {host[1]}-{host[2]}")
    return report


def run(args):
    urls = sources()
    if args.command == "refresh":
        refresh(urls)
        print(f"Updated {len(urls)} inputs. Run check to review changes.")
        return 0
    inputs = dict(verified_inputs(urls))
    if args.command == "verify":
        print(f"Verified {len(inputs)} installers")
        return 0
    if args.binary:
        binary = args.binary.resolve()
    else:
        subprocess.run(["cargo", "build", "--locked", "--offline", "--bin", "unpipe"],
                       cwd=CARGO_ROOT, check=True)
        binary = (CARGO_TARGET / "debug" / "unpipe").resolve()
    platforms = list(dict.fromkeys(args.platform or PLATFORMS))
    reports = {}
    with tempfile.TemporaryDirectory() as work:
        for platform in platforms:
            for name, data in inputs.items():
                try:
                    report = review(binary, data, work, platform)
                except (ValueError, subprocess.SubprocessError) as error:
                    raise ValueError(f"{platform}/{name}: {error}") from error
                reports[Path(platform) / f"{name}.txt"] = report

    changed = 0
    for name, report in reports.items():
        baseline = SNAPSHOTS / name
        if args.command == "update":
            save(baseline, report.encode())
            continue
        actual = UNPIPE_REPORTS / name
        save(actual, report.encode())
        if not baseline.exists():
            changed += 1
            print(f"Missing baseline {name}. Review {actual} before running update.")
            continue
        expected = baseline.read_text(encoding="utf-8")
        if expected != report:
            changed += 1
            sys.stdout.writelines(difflib.unified_diff(
                expected.splitlines(True), report.splitlines(True),
                str(baseline.relative_to(CARGO_ROOT)), os.path.relpath(actual, CARGO_ROOT),
            ))
    print(f"{args.command}: {len(reports)} reports for {', '.join(platforms)}" +
          (f", {changed} differences" if args.command == "check" else ""))
    return int(bool(changed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", nargs="?", default="check",
                        choices=("check", "verify", "update", "refresh"))
    parser.add_argument("--platform", action="append", type=platform_name, metavar="OS-ARCH",
                        help="select a platform (repeatable); defaults to " + ", ".join(PLATFORMS))
    parser.add_argument("--binary", type=Path, help="use this unpipe instead of building")
    try:
        sys.exit(run(parser.parse_args()))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"installer reviews: {error}", file=sys.stderr)
        sys.exit(2)
