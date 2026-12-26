"""Read hash-pinned source as text only. Never run completers or generators."""
import argparse
import hashlib
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
# Intentionally a subset. Unrecognised declarations must be reviewed.
FLAG = re.compile(
    r'^\s*rootCmd\.Flags\(\)\.(Bool|StringArray|String)(P|S)?\("([\w-]+)",'
    r'(?: "([\w-]+)",)?'
)
PILOT = {
    "git": {"C", "c", "version", "no-optional-locks"},
    "grep": {"max-count", "regexp", "file", "exclude-from", "color"},
    "rg": {"pre", "regexp", "file", "files"},
    "dd": set(),
    "chmod": {"R", "recursive", "reference"},
}


def read(root, lock, project, filename):
    path = root / project / filename
    if path.stat().st_size > 256 * 1024:
        raise ValueError(f"oversized input: {path}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != lock[project]["sha256"][filename]:
        raise ValueError(f"unreviewed revision: {path}")
    return data.decode("utf-8")


def declarations(text, command):
    options = {}
    total = 0
    for line in text.splitlines():
        if not line.lstrip().startswith("rootCmd.Flags()."):
            continue
        match = FLAG.match(line)
        if not match:
            raise ValueError(f"unknown registration in {command}")
        kind, style, name, short = match.groups()
        total += 1
        if name not in PILOT[command]:
            continue
        flags = [] if style == "S" else ["--" + name]
        if style:
            flags.append("-" + short)
        arity = "none" if kind == "Bool" else "required"
        if f'rootCmd.Flag("{name}").NoOptDefVal' in text:
            arity = "optional"
        hint = re.search(rf'"{re.escape(name)}":\s+carapace\.Action(Files|Directories)\(', text)
        for flag in flags:
            if flag in options:
                raise ValueError(f"conflicting flag {command} {flag}")
            options[flag] = {"arity": arity, "name": name}
            if hint:
                options[flag]["hint"] = hint[1].lower()
    return {"root_flags": total, "selected": options,
            "multipart_callback": "ActionMultiParts(" in text}


def audit(root):
    lock = json.loads((HERE / "sources.json").read_text())
    result = {}
    for filename in lock["carapace-bin"]["sha256"]:
        text = read(root, lock, "carapace-bin", filename)
        if filename.endswith("/root.go"):
            _, dialect, tool, _, _ = filename.split("/")
            command = tool.removesuffix("_completer")
            result[f"{dialect}/{command}"] = declarations(text, command)
    for filename in lock["annotations"]["sha256"]:
        text = read(root, lock, "annotations", filename)
        if filename.endswith("grep.json"):
            options = result["common/grep"]["selected"]
            for *names, value in json.loads(text)["option"]:
                for name in names:
                    if name in options:
                        options[name]["pash"] = value
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_root", type=Path)
    parser.add_argument("--update", action="store_true")
    args = parser.parse_args()
    output = json.dumps(audit(args.source_root), indent=2, sort_keys=True) + "\n"
    baseline = HERE / "pilot.json"
    if args.update:
        baseline.write_text(output, encoding="utf-8")
    elif output != baseline.read_text(encoding="utf-8"):
        raise SystemExit("pilot changed; inspect the source lock and proposed grammar diff")
    else:
        print("Pinned pilot matches")
