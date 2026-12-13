"""Normalize the official UTF-8 Public Suffix List into offline ASCII data."""
import sys

raw = sys.stdin.buffer.read().decode("utf8").splitlines()
assert "// ===END PRIVATE DOMAINS===" in raw
print("\n".join(raw[:10]))
print("// Derived offline. Only multi-label rules are needed for parent domains.")
for rule in raw:
    if not rule or rule.startswith("//") or "." not in rule:
        continue
    labels = rule.removeprefix("!").split(".")
    ascii_rule = ".".join(s if s.isascii() else "xn--" + s.encode("punycode").decode("ascii")
                          for s in labels)
    print(("!" if rule.startswith("!") else "") + ascii_rule)
