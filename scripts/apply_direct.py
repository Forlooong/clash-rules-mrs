"""Apply the pinned exchange list to Mihomo's compiled domain providers."""

import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


SOURCE = Path(__file__).resolve().parents[1] / "rules" / "exchange-direct.txt"


def load_rules(path):
    rules = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        rule = line.partition("#")[0].strip().lower()
        if not rule:
            continue
        # Only allow domain suffixes and exact hosts, never keywords or bare TLDs.
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if not re.fullmatch(rf"(?:\+\.)?{label}(?:\.{label})+", rule):
            raise ValueError(f"{path}:{number}: invalid domain rule {rule!r}")
        rules.add(rule)
    if not {"+.bybit.com", "+.binance.com"} <= rules:
        raise ValueError("Both exchange domains must be present")
    return rules


def merge_direct(rules, fixed):
    # Mihomo serializes the apex plus a subdomain wildcard as one +. rule.
    merged = rules | fixed
    for rule in fixed:
        host = rule[2:] if rule.startswith("+.") else rule
        if "+." + host in merged or "." + host in merged:
            merged.discard(host)
            merged.discard("." + host)
            merged.add("+." + host)
    return merged


def filter_proxy(rules, fixed):
    roots = {entry[2:] for entry in fixed if entry.startswith("+.")}
    suffixes = tuple("." + root for root in roots)
    # Keep shared parents such as +.github.io and lookalikes such as notbybit.com.
    return {rule for rule in rules
            if rule not in fixed and rule not in roots and not rule.endswith(suffixes)}


def convert(fmt, source, target):
    subprocess.run(["mihomo", "convert-ruleset", "domain", fmt, source, target],
                   check=True)


def dump(mrs, text):
    convert("mrs", mrs, text)
    return set(text.read_text(encoding="utf-8").splitlines())


def apply(out):
    fixed = load_rules(SOURCE)
    with TemporaryDirectory() as tmp:
        text = Path(tmp) / "domains.txt"
        for name in ("exchange-direct", "direct", "proxy", "gfw", "greatfire"):
            mrs = out / f"{name}.mrs"
            # Let Mihomo parse upstream YAML and export canonical domain rules.
            original = set() if name == "exchange-direct" else dump(mrs, text)
            if name in ("exchange-direct", "direct"):
                updated = merge_direct(original, fixed)
            else:
                updated = filter_proxy(original, fixed)
            if updated != original:
                text.write_text("\n".join(sorted(updated)) + "\n", encoding="utf-8")
                convert("text", text, mrs)
                if dump(mrs, text) != updated:
                    raise ValueError(f"{mrs}: compiled rules differ from expected rules")
            print(f"  -> {mrs}: {len(original)} -> {len(updated)} rules")


if __name__ == "__main__":
    apply(Path(sys.argv[1]))
