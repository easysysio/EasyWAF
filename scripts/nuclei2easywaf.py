#!/usr/bin/env python3
"""Convert Nuclei CVE templates into an EasyWAF rule set: each template's
attack request, as a rule that recognises it.

    nuclei2easywaf.py http/cves -o set.rules.toml --report refused.txt \\
        --set-id nuclei-cves --set-name "..." --severity high --severity critical

Run from the directory holding the templates: like the other converters, it
reads and writes nothing outside the directory it runs from. Needs PyYAML
(Debian: python3-yaml).

A Nuclei template is a scanner's probe, not a detection: it says what to send,
and decides from the response. What converts is the sending. Every literal
part of the request — the path and query, the body, a header carrying the
payload — must appear, in order, for the rule to fire; Nuclei's variables,
random strings and helper functions are gaps between them. So a rule matches
the exploit as the template sends it, which is what mass scanning built on
Nuclei sends, and what an attacker copying the template sends.

What is taken
    `http` requests — raw, or a method with paths — of templates whose
    severity is one of --severity and whose id is a CVE. A request is taken
    only if what it sends carries an attack payload: traversal, injection,
    script, a template or expression language, a scheme or file an exploit
    reaches for (see PAYLOAD). A request without one — a login, a version
    check, the vulnerable page fetched plainly — is what every user of that
    software sends, and is refused.

How a request becomes conditions
    URL       the target's literal parts, percent-decoded once, in order, case
              aside; anchored at the start when the template writes the path
              from the root
    METHOD    when it is not GET
    BODY      the body's literal lines, in order, as sent
    HEADER:x  a header whose value carries a payload, by its literal parts

Ids
    4000000000000 + year × 100000000 + number × 10 + the request's place in
    the template: CVE-2021-26084's first request is 4202100260840. At most
    ten requests per template are taken.
"""

import argparse
import os
import re
import sys
from collections import Counter
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import suricata2easywaf as suricata  # noqa: E402
from modsec2easywaf import matches_ordinary_traffic, output_file, within_cwd  # noqa: E402

try:
    import yaml
except ImportError:                      # reported when a template is read
    yaml = None

ID_BASE = 4_000_000_000_000

# An attack payload, in the text a request sends. A request carrying none is
# not taken: it is what any client of the software sends.
PAYLOAD = re.compile(r"""(?ix)
    \.\./ | \.\.\\ | /etc/(?:passwd|shadow|hosts) | win\.ini | boot\.ini | /proc/self
  | <\s*script | javascript: | \bon(?:error|load|mouseover|focus)\s*= | \balert\( | \bprompt\( | \bconfirm\(
  | \$\{ | \#\{ | %\{ | \{\{ | <% | \bT\( | @java
  | union[\s\S]{0,40}select | select[\s\S]{1,120}\bfrom\b | \bsleep\( | benchmark\( | waitfor\s+delay
  | pg_sleep | extractvalue\( | updatexml\( | load_file\( | into\s+(?:out|dump)file | information_schema
  | '\s*(?:or|and)\s | "\s*(?:or|and)\s | \bor\s+\d+=\d+ | --\s*$ | /\*.*\*/
  | (?:[;|`]|&&)\s*(?:id|cat|ls|wget|curl|echo|sh|bash|nc|ping|uname|whoami|nslookup|powershell)(?:[\s;|`)&+]|$) | \$\([^)]*\)
  | (?:php|file|data|expect|phar|gopher|dict|jar|netdoc)://
  | jndi: | <!entity | <!doctype | <\?php | <\?xml[\s\S]*<!
  | \beval\( | base64_decode\( | \bsystem\( | \bexec\( | passthru\( | shell_exec | popen\( | assert\(
  | getruntime | processbuilder | java\.lang | classloader | ognl | xwork | \bnew\s+java
  | rO0AB | aced0005 | __proto__ | constructor\[ | 169\.254\.169\.254 | metadata\.google
  | cmd\.exe | /bin/(?:sh|bash) | xp_cmdshell | \bchar\(\d | \bchr\(\d | concat\( | %00 | \x00
""")

# A Nuclei expression: a variable, a random value, a helper function's result.
EXPRESSION = re.compile(r"\{\{.*?\}\}|§[^§]*§", re.S)
BASES = ("{{BaseURL}}", "{{RootURL}}")
# Headers whose value says nothing about the attack.
PLAIN_HEADERS = {"host", "content-length", "connection", "accept", "accept-encoding",
                 "accept-language", "user-agent", "origin", "referer", "cookie", "authorization",
                 "content-type", "cache-control", "pragma", "upgrade-insecure-requests"}
CVE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$", re.I)
GAP = "(?s:.*?)"
MAX_BODY_LINES = 12


class Refuse(Exception):
    pass


def literal(text):
    try:
        return suricata.literal(text.encode("utf-8"))
    except suricata.Refuse as e:
        raise Refuse(str(e))


def fragments(text):
    """The literal parts of `text` around its Nuclei expressions, and whether
    it starts and ends with one. A brace pair left over is an expression
    nested or written in a way this does not read, not text that is sent."""
    parts = EXPRESSION.split(text)
    if any("{{" in p or "}}" in p for p in parts):
        raise Refuse("an expression this converter does not read")
    return parts, (parts[0] == ""), (parts[-1] == "")


def joined(parts):
    return GAP.join(literal(p) for p in parts if p)


def substitute(text, variables):
    """Nuclei variables with a plain value, written in; the rest stay gaps."""
    def one(m):
        name = m.group(0)[2:-2].strip()
        value = variables.get(name)
        return value if isinstance(value, str) and "{{" not in value and "§" not in value else m.group(0)
    return re.sub(r"\{\{\s*[A-Za-z_][\w-]*\s*\}\}", one, text)


def requests_of(entry, variables):
    """Each request an `http` entry sends, as (method, target, headers, body)."""
    out = []
    for raw in entry.get("raw") or []:
        text = substitute(str(raw), variables).replace("\r\n", "\n")
        lines = text.split("\n")
        while lines and (lines[0].startswith("@") or not lines[0].strip()):
            lines.pop(0)
        if not lines:
            continue
        parts = lines[0].split()
        if len(parts) < 2:
            raise Refuse("a raw request without a request line")
        method, target = parts[0], parts[1]
        headers, i = [], 1
        while i < len(lines) and lines[i].strip():
            name, _, value = lines[i].partition(":")
            headers.append((name.strip(), value.strip()))
            i += 1
        body = "\n".join(lines[i + 1:]).strip("\n")
        out.append((method, target, headers, body, True))
    for path in entry.get("path") or []:
        headers = [(str(k), str(v)) for k, v in (entry.get("headers") or {}).items()]
        out.append((str(entry.get("method", "GET")), substitute(str(path), variables), headers,
                    substitute(str(entry.get("body") or ""), variables).strip("\n"), False))
    return out


def conditions(method, target, headers, body, raw):
    """A request's conditions, [(zone, pattern)], or raise Refuse."""
    rooted = raw
    for base in BASES:
        if target.startswith(base):
            target, rooted = target[len(base):], False
    if target.startswith(("http://", "https://")) or target.startswith("{{Hostname}}"):
        raise Refuse("a request to another address")
    if not target.startswith("/") and not target.startswith("{{"):
        target = "/" + target
    sent = []                                  # the literal text sent, for PAYLOAD
    conds = []

    parts, gap_first, _ = fragments(target)
    parts = [unquote(p, errors="replace") for p in parts]
    sent += parts
    url = joined(parts)
    if not url:
        raise Refuse("a target with no literal part")
    anchored = rooted and not gap_first
    if url != "/":                             # every request's path starts so
        conds.append(("URL", ("^" if anchored else "") + f"(?i:{url})"))

    if method.upper() != "GET":
        if not re.fullmatch(r"[A-Za-z]+", method):
            raise Refuse(f"a method that is not a word ({method})")
        conds.append(("METHOD", f"^{method.upper()}$"))

    for name, value in headers:
        if name.lower() in PLAIN_HEADERS and not PAYLOAD.search(EXPRESSION.sub("", value)):
            continue
        hparts, _, _ = fragments(value)
        if not PAYLOAD.search(" ".join(hparts)):
            continue
        if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", name):
            raise Refuse(f"a header name EasyWAF does not read ({name})")
        sent += hparts
        conds.append((f"HEADER:{name}", joined(hparts)))

    if body.strip():
        lines = []
        for line in body.split("\n"):
            lparts, _, _ = fragments(line.strip())
            lines += [p for p in lparts if p.strip()]
        sent += lines
        if lines:
            conds.append(("BODY", GAP.join(literal(p) for p in lines[:MAX_BODY_LINES])))

    if not PAYLOAD.search("\n".join(sent)):
        raise Refuse("no attack payload: what any client of the software sends")
    if all(matches_ordinary_traffic(p) for _, p in conds):
        raise Refuse("matches ordinary traffic")
    # The method last: it holds on many requests, so the engine is stopped
    # sooner by a condition that holds on few.
    return sorted(conds, key=lambda c: c[0] == "METHOD")


def convert_template(doc, severities):
    """A template as (rules, refusals), or raise Refuse for the whole of it."""
    tid = str(doc.get("id", ""))
    info = doc.get("info") or {}
    severity = str(info.get("severity", "")).lower()
    if severity not in severities:
        raise Refuse(f"severity {severity or 'none'}")
    m = CVE.match(tid)
    if not m:
        raise Refuse("an id that is not a CVE")
    entries = doc.get("http") or doc.get("requests") or []
    if not entries:
        raise Refuse("no http requests")
    variables = {str(k): v for k, v in (doc.get("variables") or {}).items()}
    base = ID_BASE + int(m.group(1)) * 100_000_000 + int(m.group(2)) * 10
    rules, refusals, seen, place = [], [], set(), 0
    for entry in entries:
        for method, target, headers, body, raw in requests_of(entry, variables):
            if place >= 10:
                refusals.append("more than ten requests; the rest are left out")
                return rules, refusals
            try:
                conds = conditions(method, target, headers, body, raw)
            except Refuse as e:
                refusals.append(str(e))
                place += 1
                continue
            key = tuple(conds)
            if key not in seen:
                seen.add(key)
                rules.append({
                    "id": base + place,
                    "name": f"{tid.upper()}: {info.get('name', tid)}",
                    "description": f"From Nuclei template {tid} ({severity})",
                    "score": 10,
                    "conds": [(z, p, False, None, []) for z, p in conds],
                })
            place += 1
    return rules, refusals


def templates(paths):
    for path in paths:
        real = within_cwd(path)
        if os.path.isdir(real):
            for root, dirs, files in os.walk(real):
                dirs.sort()
                for f in sorted(files):
                    if f.endswith(".yaml"):
                        yield os.path.join(root, f)
        elif real.endswith(".yaml"):
            yield real


def convert(paths, severities):
    if yaml is None:
        raise SystemExit("nuclei2easywaf.py needs PyYAML (Debian: apt install python3-yaml)")
    rules, refused, stats = [], [], Counter()
    for path in templates(paths):
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        name = os.path.basename(path)[:-5]
        try:
            doc = yaml.safe_load(text)
            if not isinstance(doc, dict):
                raise Refuse("not a template")
            got, why = convert_template(doc, severities)
        except Refuse as e:
            stats[f"left out: {e}"] += 1
            continue
        except Exception as e:                     # a template this does not read
            refused.append((name, f"could not be read ({type(e).__name__})"))
            stats["refused: could not be read"] += 1
            continue
        for w in why:
            refused.append((name, w))
        if got:
            rules += got
            stats["templates converted"] += 1
        else:
            stats["templates with no request taken"] += 1
    stats["rules"] = len(rules)
    return rules, refused, stats


def self_test():
    failures = []
    def check(ok, what):
        if not ok:
            failures.append(what)
    def one(doc):
        try:
            return convert_template(doc, {"high", "critical"})
        except Refuse as e:
            return str(e)

    confluence = {"id": "CVE-2021-26084", "info": {"name": "Confluence - RCE", "severity": "critical"},
                  "http": [{"raw": ["POST /{{path}} HTTP/1.1\nHost: {{Hostname}}\n"
                                    "Content-Type: application/x-www-form-urlencoded\n\n"
                                    "queryString=aaaa\\u0027%2b#{16*8787}%2b\\u0027bbb\n"],
                            "payloads": {"path": ["pages/createpage.action"]}}]}
    rules, why = one(confluence)
    check(len(rules) == 1 and rules[0]["id"] == 4202100260840, f"one rule, numbered by its CVE: {rules}")
    conds = [(c[0], c[1]) for c in rules[0]["conds"]] if rules else []
    check(conds and not any(z == "URL" for z, _ in conds), f"a path that is all gap is no condition: {conds}")
    check(conds and conds[-1] == ("METHOD", "^POST$"), f"the method, last: {conds}")
    check(any(z == "BODY" and "\\#\\{16\\*8787\\}" in p for z, p in conds), f"the body as sent: {conds}")

    traversal = {"id": "CVE-2020-0001", "info": {"name": "t", "severity": "high"},
                 "http": [{"method": "GET", "path": ["{{BaseURL}}/files/..%2f..%2fetc/passwd",
                                                     "{{BaseURL}}/login"]}]}
    rules, why = one(traversal)
    check(len(rules) == 1 and rules[0]["conds"][0][1] == "(?i:/files/\\.\\./\\.\\./etc/passwd)",
          f"decoded once, not anchored after BaseURL: {rules}")
    check(why == ["no attack payload: what any client of the software sends"], f"the plain path refused: {why}")
    check(not PAYLOAD.search("/view.php?page=1&id=5") and PAYLOAD.search("/ping?host=1;id") and
          PAYLOAD.search("/x?c=a|wget http://e/s"), "a query parameter called id is no command")

    header = {"id": "CVE-2017-5638", "info": {"name": "Struts", "severity": "critical"},
              "http": [{"method": "GET", "path": ["{{BaseURL}}/index.action"],
                        "headers": {"Content-Type": "%{#context['xwork.MethodAccessor.denyMethodExecution']=false}"}}]}
    rules, why = one(header)
    check(rules and rules[0]["conds"][1][0] == "HEADER:Content-Type", f"a payload in a header: {rules}")

    check(one({"id": "CVE-2020-0002", "info": {"severity": "medium"}, "http": []}) == "severity medium",
          "a medium template is left out")
    check(one({"id": "wp-plugin-x", "info": {"severity": "high"}, "http": []}) == "an id that is not a CVE",
          "a template without a CVE id is left out")

    if failures:
        print("\n".join("FAIL: " + f for f in failures), file=sys.stderr)
        return 1
    print("self-test passed", file=sys.stderr)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="template files or directories")
    ap.add_argument("-o", "--out")
    ap.add_argument("--report")
    ap.add_argument("--set-id", default="nuclei-imported")
    ap.add_argument("--set-name", default="Imported from Nuclei templates")
    ap.add_argument("--severity", action="append", default=[],
                    help="a severity to take (default: high and critical); repeat for more")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    severities = {s.lower() for s in args.severity} or {"high", "critical"}
    out = output_file(args.out, ".toml") if args.out else None
    report_to = output_file(args.report, ".txt") if args.report else None
    rules, refused, stats = convert(args.paths, severities)
    text = suricata.write_set(rules, args.set_id, args.set_name)
    if out:
        with open(out, "w", encoding="utf-8") as fh:  # NOSONAR: output_file() confines this to the working directory
            fh.write(text)
    else:
        print(text)
    if report_to:
        with open(report_to, "w", encoding="utf-8") as fh:  # NOSONAR: output_file() confines this to the working directory
            fh.write("Requests refused, and why\n" + "=" * 60 + "\n\n")
            for name, why in refused:
                fh.write(f"  {name}\n      {why}\n")
    print(", ".join(f"{n} {k}" for k, n in sorted(stats.items())), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
