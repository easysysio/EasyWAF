#!/usr/bin/env python3
"""Convert Snort 3 HTTP rules — the Snort community rules — into EasyWAF rule sets.

    snort2easywaf.py snort3-community.rules -o set.rules.toml --report refused.txt \\
        --set-id snort-web-apps --set-name "..." --category SERVER-WEBAPP

Run from the directory holding the rules: like the other converters, it reads
and writes nothing outside the directory it runs from.

Each rule is rewritten in Suricata's spelling and converted by
suricata2easywaf.py, so a Snort rule is held to exactly what an ET Open rule
is: converted faithfully, or refused and listed, never approximated.

What is taken
    Rules that alert on HTTP sent to a server — `service:http` or an HTTP
    buffer, `flow:...to_server`, towards $HOME_NET or $HTTP_SERVERS — whose
    message starts with one of the --category prefixes (SERVER-WEBAPP, ...),
    sent to a web port — $HTTP_PORTS, any, or 80, 443, 8000, 8080 or 8443;
    a rule for another port is written for the one server listening there,
    and with the port gone its contents would be read on every request —
    with a sid of --min-sid or more, and a classtype naming an attack on the
    server. Snort rules carry no creation date; sids are handed out in order,
    so the lowest are the oldest. Rules commented out in the file are disabled
    by Talos and stay out.

    The other classtypes are left out: web-application-activity and
    attempted-recon are mostly a request for a script's path — /upload.php,
    /backup, /robots.txt — which an IDS records and a WAF would score on sites
    that serve exactly that.

How Snort 3 becomes Suricata
    The sticky buffers have Suricata counterparts (http_uri is http.uri,
    http_client_body is http.request_body, ...). `http_header:field name`
    reads one named header, HEADER:name; `http_uri:path` reads PATH;
    pkt_data and raw_data go back to the request as one text. A content's
    modifiers, written after it with commas (`content:"x",depth 4,nocase`),
    become Suricata's own keywords, and `regex` is a pcre.

What is refused, beyond what suricata2easywaf.py refuses
    a buffer or header field with no counterpart (http_param, js_data,
    the other parts of http_uri), and an option this converter does not know.

Ids and scores
    A rule's id is 3000000 + its sid, so Snort's numbering cannot collide with
    CRS's or ET's. Every rule taken is an attack, and scores 10.
"""

import argparse
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import suricata2easywaf as suricata  # noqa: E402
from modsec2easywaf import output_file, rule_file  # noqa: E402

ID_BASE = 3000000

# Destination ports a web server is reached on. EasyWAF has no port to match,
# so a rule written for any other is for something else listening there.
WEB_PORTS = {"$HTTP_PORTS", "any", "80", "443", "8000", "8080", "8443"}

# Snort 3's sticky buffers and their Suricata names.
BUFFERS = {
    "http_uri": "http.uri", "http_raw_uri": "http.uri.raw",
    "http_header": "http.header", "http_raw_header": "http.header.raw",
    "http_client_body": "http.request_body", "http_raw_body": "http.request_body",
    "http_method": "http.method", "http_cookie": "http.cookie", "http_raw_cookie": "http.cookie",
    "http_version": "http.protocol", "http_raw_request": "http.request_line",
    "file_data": "file.data", "pkt_data": "snort.pkt_data", "raw_data": "snort.pkt_data",
}
# Buffers that read a response, kept as Suricata names so the refusal says so.
RESPONSE = {"http_stat_code": "http.stat_code", "http_stat_msg": "http.stat_msg",
            "http_raw_status": "http.response_line"}
# Headers Suricata has a buffer for; any other field reads its header by name.
FIELDS = {"user-agent": "http.user_agent", "host": "http.host", "cookie": "http.cookie",
          "referer": "http.referer", "content-type": "http.content_type", "accept": "http.accept",
          "accept-encoding": "http.accept_enc", "accept-language": "http.accept_lang",
          "connection": "http.connection", "content-length": "http.content_len"}
# Content modifiers, written after the content with commas in Snort 3.
MODIFIERS = {"depth", "offset", "distance", "within", "nocase", "fast_pattern"}
# Options with the same meaning and spelling in both.
SAME = {"msg", "flow", "reference", "classtype", "sid", "rev", "gid", "metadata", "priority",
        "isdataat", "urilen", "flowbits", "byte_test", "byte_jump", "byte_extract", "byte_math",
        "detection_filter", "dsize", "stream_size", "tag"}
DROPPED = {"service", "target"}

# Classtypes for an attack on the server itself: the rules taken.
ATTACKS = {"web-application-attack", "attempted-admin", "attempted-user", "successful-admin",
           "successful-user", "shellcode-detect", "trojan-activity", "attempted-dos",
           "denial-of-service", "unsuccessful-user", "misc-attack", "default-login-attempt"}

# Read as their own buffers by convert_rule, through the names given above.
suricata.BUFFERS["snort.pkt_data"] = "REQUEST"
suricata.BUFFERS["snort.uri.path"] = "PATH"


def header_buffer(name):
    """The Suricata buffer for `http_header:field name`, adding one that reads
    the header by name where Suricata has none."""
    name = name.strip().lower()
    if name in FIELDS:
        return FIELDS[name]
    if not re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]+", name):
        raise suricata.Refuse(f"a header field that is not a header name ({name})")
    key = f"snort.header.{name}"
    suricata.BUFFERS[key] = f"HEADER:{name}"
    return key


def split_value(value):
    """`"quoted",mod,mod 4` as the quoted part and its modifiers."""
    m = re.match(r'(!?\s*"(?:[^"\\]|\\.)*")(.*)$', value.strip(), re.S)
    if not m:
        raise suricata.Refuse("a content or regex that is not quoted")
    mods = [p.strip() for p in m.group(2).split(",") if p.strip()]
    return m.group(1), mods


def to_suricata(line):
    """A Snort 3 rule line in Suricata's spelling, or raise Refuse."""
    head, _, rest = line.partition("(")
    words = head.split()
    if len(words) == 2:                     # `alert http ( ... )`: a service rule
        words = [words[0], "http", "any", "any", "->", "any", "any"]
    if len(words) < 7:
        raise suricata.Refuse("a rule header this converter does not read")
    if words[6] not in WEB_PORTS:
        raise suricata.Refuse(f"written for port {words[6]}, not a web port")
    words[1], words[3], words[6] = "http", "any", "any"
    out = []
    for k, v in suricata.split_options(rest[:rest.rindex(")")]):
        if k in DROPPED:
            continue
        if k in SAME:
            out.append(f"{k}:{v}" if v else k)
        elif k in BUFFERS and not v:
            out.append(BUFFERS[k])
        elif k in RESPONSE:
            out.append(RESPONSE[k])
        elif k in ("http_header", "http_raw_header", "http_uri", "http_raw_uri"):
            field = re.fullmatch(r"field\s+(\S+)", v)
            if k in ("http_uri", "http_raw_uri"):
                if v.strip() != "path":
                    raise suricata.Refuse(f"http_uri:{v}, a part of the URI this converter does not read")
                out.append("snort.uri.path")
            elif field:
                out.append(header_buffer(field.group(1)))
            else:
                raise suricata.Refuse(f"{k}:{v}, which this converter does not read")
        elif k in ("content", "pcre", "regex"):
            quoted, mods = split_value(v)
            if k == "content":
                out.append(f"content:{quoted}")
                for mod in mods:
                    name, _, arg = mod.partition(" ")
                    if name not in MODIFIERS:
                        raise suricata.Refuse(f"a content modifier this converter does not know ({name})")
                    out.append(f"{name}:{arg.strip()}" if arg.strip() else name)
            else:
                flags = ""
                for mod in mods:
                    if mod == "relative":
                        flags += "R"
                    elif mod != "fast_pattern":
                        raise suricata.Refuse(f"a {k} modifier this converter does not know ({mod})")
                if flags:
                    quoted = quoted[:-1] + flags + '"'
                out.append(f"pcre:{quoted}")
        elif k == "bufferlen":
            out.append(f"bsize:{v}")
        else:
            raise suricata.Refuse(f"{k}, which this converter does not know")
    return " ".join(words) + " (" + "; ".join(out) + ";)"


def is_http(line):
    return ("service:http" in line or re.search(r"\bhttp_[a-z_]+", line) is not None
            or line.split()[1:2] == ["http"])


def convert(paths, categories, min_sid):
    rules, refused, stats = [], [], Counter()
    for path in paths:
        with open(rule_file(path, ".rules"), encoding="utf-8", errors="replace") as fh:  # NOSONAR: rule_file() confines this to the working directory
            lines = fh.readlines()
        for line in lines:
            line = line.strip()
            if not line.startswith("alert ") or not is_http(line):
                continue
            msg = re.search(r'msg:"([^"]*)"', line)
            msg = msg.group(1) if msg else ""
            if not any(msg.startswith(c + " ") for c in categories):
                continue
            m = re.search(r"\bsid:\s*(\d+)", line)
            sid = int(m.group(1)) if m else 0
            if sid < min_sid:
                stats[f"sid below {min_sid}"] += 1
                continue
            classtype = re.search(r"\bclasstype:\s*([\w-]+)", line)
            classtype = classtype.group(1) if classtype else "none"
            if classtype not in ATTACKS:
                stats[f"not an attack ({classtype})"] += 1
                continue
            try:
                translated = to_suricata(line)
                if not suricata.inbound(translated.split("(")[0]):
                    stats["not towards a server"] += 1
                    continue
                _, rule = suricata.convert_rule(translated)
            except suricata.Refuse as e:
                refused.append((sid, str(e)))
                stats[f"refused: {e}"] += 1
                continue
            except (ValueError, KeyError, IndexError) as e:
                refused.append((sid, f"could not be read ({e})"))
                stats["refused: could not be read"] += 1
                continue
            opts = dict(suricata.split_options(line[line.index("(") + 1:line.rindex(")")]))
            cves = sorted({v.split(",", 1)[1].strip() for k, v in suricata.split_options(line[line.index("(") + 1:line.rindex(")")])
                           if k == "reference" and v.startswith("cve,")})
            rule["id"] = ID_BASE + sid
            rule["name"] = msg
            rule["description"] = (f"From Snort community rule {sid} rev {opts.get('rev', '1')}"
                                   + (f", {', '.join('CVE-' + c for c in cves)}" if cves else ""))
            rule["score"] = 10
            rules.append(rule)
            stats["converted"] += 1
    return rules, refused, stats


def self_test():
    failures = []
    def check(ok, what):
        if not ok:
            failures.append(what)
    def one(line):
        try:
            return suricata.convert_rule(to_suricata(line))[1]
        except suricata.Refuse as e:
            return str(e)

    r = one('alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS ( msg:"SERVER-WEBAPP x"; '
            'flow:to_server,established; http_uri; content:"/s.cgi",fast_pattern,nocase; content:"tmpl="; '
            'metadata:ruleset community; service:http; classtype:web-application-attack; sid:804; rev:20; )')
    check(isinstance(r, dict) and [c[0] for c in r["conds"]] == ["URL", "URL"], f"two URL conditions: {r}")
    check(isinstance(r, dict) and "(?i:/s\\.cgi)" in r["conds"][0][1], f"the fast pattern, case-blind, first: {r}")

    r = one('alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS ( msg:"SERVER-WEBAPP depth"; '
            'flow:to_server,established; content:"pccsmysqladm/incs/dbconnect.inc",depth 36,nocase; '
            'service:http; classtype:web-application-attack; sid:509; rev:18; )')
    check(isinstance(r, dict) and r["conds"][0][0] == "REQUEST" and r["conds"][0][1].startswith("^(?s:.{0,5})"),
          f"a depth on the raw request: {r}")

    r = one('alert http ( msg:"SERVER-WEBAPP header"; flow:to_server,established; '
            'http_header:field x-forwarded-for; content:"${jndi"; http_method; content:"POST"; '
            'classtype:attempted-admin; sid:300001; rev:1; )')
    check(isinstance(r, dict) and r["conds"][0][0] == "HEADER:x-forwarded-for", f"a field reads its header: {r}")

    r = one('alert http ( msg:"SERVER-WEBAPP regex"; flow:to_server,established; http_client_body; '
            'content:"cmd="; regex:"/^[a-z]+;/i",relative; sid:300002; rev:1; )')
    check(isinstance(r, dict) and r["conds"][0][0] == "BODY", f"a relative regex after its content: {r}")

    for line, why in [
        ('alert http ( msg:"SERVER-WEBAPP p"; flow:to_server; http_param:"id"; content:"x"; sid:300003; rev:1; )', "http_param"),
        ('alert http ( msg:"SERVER-WEBAPP s"; flow:to_server; http_stat_code; content:"200"; sid:300004; rev:1; )', "zone"),
        ('alert http ( msg:"SERVER-WEBAPP q"; flow:to_server; http_uri:query; content:"x"; sid:300005; rev:1; )', "part of the URI"),
        ('alert tcp $EXTERNAL_NET any -> $HOME_NET 2301 ( msg:"SERVER-WEBAPP port"; flow:to_server; content:"../"; '
         'sid:1199; rev:18; )', "port 2301"),
    ]:
        r = one(line)
        check(isinstance(r, str) and why in r, f"{why} should be refused, got {r}")

    if failures:
        print("\n".join("FAIL: " + f for f in failures), file=sys.stderr)
        return 1
    print("self-test passed", file=sys.stderr)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("-o", "--out")
    ap.add_argument("--report")
    ap.add_argument("--set-id", default="snort-imported")
    ap.add_argument("--set-name", default="Imported from the Snort community rules")
    ap.add_argument("--category", action="append", default=[],
                    help="a message prefix to take, such as SERVER-WEBAPP; repeat for more")
    ap.add_argument("--min-sid", type=int, default=0, help="only rules with this sid or a later one")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.category:
        ap.error("name at least one --category")
    out = output_file(args.out, ".toml") if args.out else None
    report_to = output_file(args.report, ".txt") if args.report else None
    rules, refused, stats = convert(args.files, args.category, args.min_sid)
    text = suricata.write_set(rules, args.set_id, args.set_name)
    if out:
        with open(out, "w", encoding="utf-8") as fh:  # NOSONAR: output_file() confines this to the working directory
            fh.write(text)
    else:
        print(text)
    if report_to:
        with open(report_to, "w", encoding="utf-8") as fh:  # NOSONAR: output_file() confines this to the working directory
            fh.write("Rules refused, and why\n" + "=" * 60 + "\n\n")
            for sid, why in refused:
                fh.write(f"  {sid}\n      {why}\n")
    left = ", ".join(f"{n} {why}" for why, n in sorted(stats.items())
                     if why != "converted" and not why.startswith("refused"))
    print(f"converted {stats['converted']}, refused {len(refused)}" + (f"; left out: {left}" if left else ""),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
