"""Write portable results and an offline HTML visualization."""
import csv
import html
import json


def _range_slot(css_class, label, start, size, address_digits):
    """Render a byte range with an inclusive end, including empty ranges."""
    if size:
        addresses = (f'<small>Start <code>0x{start:0{address_digits}x}</code></small>'
                     f'<small>End <code>0x{start + size - 1:0{address_digits}x}</code></small>')
    else:
        addresses = '<small>Empty range; no start or end address</small>'
    return (f'<div class="slot {css_class}"><strong>{html.escape(label)}: {size} bytes</strong>'
            + addresses + '</div>')


def _stack_slots(row, return_bytes):
    digits = return_bytes * 2
    start = row["buffer_address"]
    size = row["buffer_bytes"]
    return ('<div class="stack">'
            + _range_slot("buffer", "Array", start, size, digits)
            + _range_slot("gap", "Other space", start + size, row["gap_bytes"], digits)
            + _range_slot("ret", "Return address", row["return_slot"], return_bytes, digits)
            + '</div>')


def _input_trials(row, return_bytes):
    trials = row["length_trials"]
    largest = trials.get("largest_tested_full_match")
    summary = "None" if largest is None else f"{largest} bytes"
    parts = ['<section class="input-trials"><h4>Input length trials</h4>',
             '<p>Each card uses the addresses measured in that trial. '
             'The calculated input span starts at the array and covers the generated input length; '
             'it excludes any fixed stdin prefix and terminator. '
             'The bytes actually copied may differ. End addresses are inclusive.</p>',
             f'<p>Largest tested full match: <strong>{summary}</strong></p>']
    statuses = {"full_match": "Full match", "not_full_match": "Not a full match",
                "inconclusive": "Inconclusive"}
    for trial in trials.get("trials", []):
        length = trial["input_length"]
        status = statuses.get(trial.get("status"), trial.get("status", "Unknown"))
        parts.append(f'<div class="trial"><h5>Input length: {length} bytes</h5>'
                     f'<p>Result: <strong>{html.escape(status)}</strong></p>')
        measurement = trial.get("measurement", {})
        if measurement.get("status") == "ok":
            width = measurement.get("return_address_bytes", measurement.get("bits", return_bytes * 8) // 8)
            parts.append(_range_slot("input", "Input span (calculated)",
                                     measurement["buffer_address"], length, width * 2))
            parts.append(_stack_slots(measurement, width))
        else:
            parts.append('<p>Addresses unavailable for this trial.</p>')
        if trial.get("error"):
            parts.append('<p>' + html.escape(trial["error"]) + '</p>')
        parts.append('</div>')
    parts.append('<details><summary>Raw input length trial data</summary><pre>'
                 + html.escape(json.dumps(trials, indent=2)) + '</pre></details></section>')
    return ''.join(parts)


def write_report(directory, results, metadata):
    (directory / "results.json").write_text(json.dumps(
        {"metadata": metadata, "results": results}, indent=2), encoding="utf-8")
    fields = ["architecture", "buffer_size", "optimization", "status", "buffer_bytes", "offset",
              "gap_bytes", "buffer_address", "return_slot", "error",
              "verification_status", "return_changed", "largest_tested_full_match", "trial_failures",
              "bits", "return_address_bytes", "frame_register"]
    table_fields = fields[:7]
    with (directory / "results.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(results)
    escape = lambda value: html.escape(str(value))
    rows = []
    diagrams = []
    for row in results:
        rows.append("<tr>" + "".join("<td>" + escape(row.get(k, "")) + "</td>"
                    for k in table_fields) + "</tr>")
        return_bytes = row.get("return_address_bytes", row.get("bits", 32) // 8)
        address_digits = return_bytes * 2
        title = f'{return_bytes * 8}-bit / {row["buffer_size"]} bytes / {row["optimization"]}'
        diagrams.append(f'<article><h3>{escape(title)}</h3>')
        if row["status"] == "ok":
            diagrams.append(_stack_slots(row, return_bytes) +
                f'<p>Buffer 0x{row["buffer_address"]:0{address_digits}x} → return slot '
                f'0x{row["return_slot"]:0{address_digits}x}; offset {row["offset"]} bytes.</p>')
        else:
            diagrams.append(f'<p>{escape(row.get("error", ""))}</p>')
        if "length_trials" in row:
            diagrams.append(_input_trials(row, return_bytes))
        if "verification" in row:
            diagrams.append('<details><summary>Input behavior verification</summary><pre>'
                            + escape(json.dumps(row["verification"], indent=2)) + '</pre></details>')
        diagrams.append('</article>')
    document = '''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>StackSeeker results</title><style>
body{font:16px system-ui;max-width:1100px;margin:40px auto;padding:0 20px;color:#182536}
table{border-collapse:collapse;width:100%}td,th{padding:10px;border:1px solid #ccd5df;text-align:left}
article{border:1px solid #ccd5df;border-radius:8px;padding:16px;margin:16px 0}
.stack{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}.stack .slot{flex:1;min-width:210px}
.slot{padding:16px;border-radius:4px}.slot strong,.slot small{display:block}
.slot small{margin-top:6px}.slot code{white-space:nowrap}
.buffer{background:#b8e4fa}.gap{background:#e3e7ec}.ret{background:#ffcfac}
.input{background:#d7f0d9}.trial{border:1px solid #ccd5df;border-radius:6px;padding:16px;margin:16px 0}
h4{font-size:1.15rem}h5{font-size:1rem;margin:0}summary{cursor:pointer}details{margin:16px 0}
pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>StackSeeker</h1>
<p>Measured x86 stack layouts, with each configuration labeled 32-bit or 64-bit.
Regions run from lower to higher addresses. Each slot shows its start and inclusive end address.
Diagrams are schematic, not to scale. Other space can include padding, saved
registers and local variables. This report does not establish an overflow vulnerability.</p>
'''
    document += "<table><tr>" + "".join("<th>" + escape(k) + "</th>" for k in table_fields)
    document += "</tr>" + "".join(rows) + "</table>" + "".join(diagrams)
    document += "<h2>Build environment</h2><pre>" + escape(json.dumps(metadata, indent=2)) + "</pre></html>"
    (directory / "report.html").write_text(document, encoding="utf-8")
