"""Render the parser test results as Markdown for the pull request comment and the job summary."""
import json

MARKER = "<!-- parser-test-results -->"
LIMIT = 60000  # GitHub rejects comments over 65536 characters


def flatten(value, prefix=""):
    if not isinstance(value, dict):
        return {prefix: value}
    flat = {}
    for key, item in value.items():
        flat.update(flatten(item, f"{prefix}.{key}" if prefix else key))
    return flat


def differences(expected, sent):
    """(field, expected, actual) for everything that differs. `sent` is the list of exports for one message."""
    if len(sent) != 1:
        return [("messages sent to Loki", 1, len(sent))]
    want, got = flatten(expected), flatten(sent[0])
    missing = "(absent)"
    return [(key, want.get(key, missing), got.get(key, missing))
            for key in sorted(want.keys() | got.keys()) if want.get(key, missing) != got.get(key, missing)]


def cell(value):
    text = value if isinstance(value, str) else json.dumps(value)
    return "`" + text.replace("`", "'").replace("|", "\\|").replace("\n", " ") + "`"


def block(title, text, lang):
    return f"<details><summary>{title}</summary>\n\n````{lang}\n{text}\n````\n\n</details>\n\n"


def render(results, commit="", others=()):
    """
    `results`: fixture tests, dicts with name, passed, message, expected, sent and error.
    `others`: the remaining tests, dicts with name, passed and error.
    """
    total = len(results) + len(others)
    failed = [r for r in [*results, *others] if not r["passed"]]
    head = f"❌ {len(failed)} of {total} tests failed" if failed else f"✅ All {total} tests passed"
    if not results:
        head = "❌ No fixtures ran; check the job log"
    out = [MARKER, f"### Parser tests: {head}", f"Commit `{commit[:7]}`" if commit else "", ""]
    if others:
        out += ["| Result | Test |", "|:---:|---|"]
        out += [f"| {'✅' if r['passed'] else '❌'} | `{r['name']}` |" for r in sorted(others, key=lambda r: r["passed"])]
        out += [""]
        for r in others:
            if not r["passed"]:
                out += [block(f"❌ {r['name']}", r["error"][-2000:], "text")]
    out += ["| Result | Fixture | Type | Service | Level | Fields |", "|:---:|---|---|---|---|---:|"]
    for r in sorted(results, key=lambda r: (r["passed"], r["name"])):
        first = r["sent"][0] if r["sent"] else {"labels": {}, "record": {}}
        labels = first["labels"]
        fields = f"{len(labels)} labels, {len(first['record'])} record"
        out.append(f"| {'✅' if r['passed'] else '❌'} | `{r['name']}` | {labels.get('type', '-')} | "
                   f"{labels.get('service_name', '-')} | {labels.get('level', '-')} | {fields} |")
    text = "\n".join(out) + "\n"

    # Failures first, so that they survive if the comment has to be cut short.
    for r in sorted(results, key=lambda r: (r["passed"], r["name"])):
        part = f"\n#### {'✅' if r['passed'] else '❌'} {r['name']}\n\n"
        if not r["passed"]:
            rows = differences(r["expected"], r["sent"])
            if r["error"]:
                part += block("Error", r["error"][-2000:], "text")
            if rows:
                part += "| Field | Expected | Actual |\n|---|---|---|\n"
                part += "".join(f"| {cell(k)} | {cell(w)} | {cell(g)} |\n" for k, w, g in rows) + "\n"
        part += block("Input message", r["message"], "text")
        part += block("Parsed output", json.dumps(r["sent"], indent=2), "json")
        if len(text) + len(part) > LIMIT:
            text += "\n_Details cut short. The full results are in the job summary._\n"
            break
        text += part
    return text
