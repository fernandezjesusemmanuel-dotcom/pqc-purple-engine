"""Apply validated edits to a config text. Pure functions + unified diff."""
import difflib
import re


def _comment(ids):
    return "# pqc-purple-engine: " + ", ".join(sorted(set(ids)))


def apply_nginx(text, edits):
    for e in edits:
        d, v = e["directive"], e["value"]
        pat = re.compile(rf"^([ \t]*){re.escape(d)}[ \t]+[^;\n]*;.*$", re.M)
        if pat.search(text):
            text = pat.sub(lambda m: f"{m.group(1)}{_comment(e['ids'])}\n{m.group(1)}{d} {v};", text)
            continue
        lines = text.split("\n")
        idx = [i for i, l in enumerate(lines) if re.match(r"\s*ssl_\w+", l)] or \
              [i for i, l in enumerate(lines) if re.match(r"\s*listen\b", l)]
        if not idx:
            raise ValueError(f"nowhere to insert '{d}' in nginx config")
        i = idx[-1]
        indent = re.match(r"\s*", lines[i]).group(0)
        lines[i + 1:i + 1] = [f"{indent}{_comment(e['ids'])}", f"{indent}{d} {v};"]
        text = "\n".join(lines)
    return text


def apply_sshd(text, edits):
    for e in edits:
        d, v = e["directive"], e["value"]
        pat = re.compile(rf"^[ \t]*{re.escape(d)}[ \t]+.*$", re.M | re.I)
        # comment goes on its own line: sshd_config does not allow trailing comments after values
        block = f"{_comment(e['ids'])}\n{d} {v}"
        if pat.search(text):
            text = pat.sub(lambda m: block, text)
        else:
            text = text.rstrip("\n") + "\n" + block + "\n"
    return text


APPLY = {"nginx": apply_nginx, "sshd": apply_sshd}


def apply_edits(service, text, edits):
    return APPLY[service](text, edits)


def unified_diff(old, new, name):
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                        f"a/{name}", f"b/{name}"))
