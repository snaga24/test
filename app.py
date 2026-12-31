import os
import logging
from io import BytesIO
from datetime import datetime, date
from flask import Flask, jsonify, render_template_string, send_file
import pandas as pd
import urllib.request

app = Flask(__name__)
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
app.logger.setLevel(os.getenv("LOG_LEVEL", "INFO").upper())

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKBOOK_PATH = os.getenv("WORKBOOK_PATH", os.path.join(BASE_DIR, "clusters.xlsx"))
WORKBOOK_URL = os.getenv("CERTIFICATE_WORKBOOK_URL", "").strip()
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()

API_SHEET = os.getenv("API_SHEET_NAME", "API Certificates")
CONSOLE_SHEET = os.getenv("CONSOLE_SHEET_NAME", "Console Certificates")

# These are the eight columns in the workbook shown in the supplied screenshot.
COLUMN_MAP = {
    "Cluster Name": "cluster_name",
    "URL": "url",
    "Expire Year": "expire_year",
    "Expire Month": "expire_month",
    "Expire Date": "expire_date",
    "Days Left": "days_left",
    "Status": "status",
    "Last Checked UTC": "last_checked",
}
REQUIRED_COLUMNS = list(COLUMN_MAP.keys())


def get_workbook_source():
    """Return a local workbook path or an in-memory copy downloaded from GitHub."""
    if WORKBOOK_URL:
        headers = {"User-Agent": "VCC-Certificate-Dashboard"}
        if GITHUB_TOKEN:
            headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
        request = urllib.request.Request(WORKBOOK_URL, headers=headers)
        with urllib.request.urlopen(request, timeout=30) as response:
            return BytesIO(response.read())

    if not os.path.isfile(WORKBOOK_PATH):
        raise FileNotFoundError(
            f"Workbook not found at {WORKBOOK_PATH!r}. "
            "Place clusters.xlsx beside app.py or set WORKBOOK_PATH / "
            "CERTIFICATE_WORKBOOK_URL."
        )
    return WORKBOOK_PATH


def json_safe(value):
    """Convert pandas/numpy/date values into JSON-serializable values."""
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass

    if isinstance(value, (pd.Timestamp, datetime, date)):
        return value.isoformat(sep=" ", timespec="minutes") if isinstance(
            value, (pd.Timestamp, datetime)
        ) else value.isoformat()

    if hasattr(value, "item"):
        try:
            value = value.item()
        except (ValueError, AttributeError):
            pass

    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def load_sheet(excel_source, sheet_name, certificate_type):
    df = pd.read_excel(excel_source, sheet_name=sheet_name, engine="openpyxl")
    df.columns = [str(col).strip() for col in df.columns]

    missing = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(
            f"Worksheet {sheet_name!r} is missing required column(s): "
            + ", ".join(missing)
        )

    # Ignore completely empty rows.
    df = df.dropna(how="all", subset=REQUIRED_COLUMNS)

    records = []
    for _, row in df.iterrows():
        item = {
            "certificate_type": certificate_type,
            "error": None,
        }
        for excel_name, api_name in COLUMN_MAP.items():
            item[api_name] = json_safe(row[excel_name])
        records.append(item)

    return records


def get_certificates():
    """Load both worksheets and return one combined list of certificate records."""
    source = get_workbook_source()

    # Read both sheets from the same workbook.
    api_records = load_sheet(source, API_SHEET, "API")
    console_records = load_sheet(source, CONSOLE_SHEET, "Console")

    combined = api_records + console_records
    for index, record in enumerate(combined, start=1):
        record["id"] = index

    app.logger.info(
        "Loaded %d API and %d Console certificates",
        len(api_records),
        len(console_records),
    )
    return combined


@app.route("/")
def index():
    return render_template_string(HTML)


@app.route("/api/certificates", methods=["GET"])
def api_certificates():
    try:
        # Keep the response as a JSON array for compatibility with the
        # existing frontend that calls response.json() and expects an array.
        return jsonify(get_certificates()), 200
    except Exception as exc:
        app.logger.exception("Unable to load certificate workbook")
        return jsonify({"error": "Unable to load certificate data",
                        "details": str(exc)}), 500


@app.route("/api/health", methods=["GET"])
def health():
    try:
        records = get_certificates()
        return jsonify({
            "status": "healthy",
            "source": "GitHub workbook" if WORKBOOK_URL else "Local Excel workbook",
            "api_count": sum(r["certificate_type"] == "API" for r in records),
            "console_count": sum(r["certificate_type"] == "Console" for r in records),
        }), 200
    except Exception as exc:
        app.logger.exception("Health check failed")
        return jsonify({"status": "error", "details": str(exc)}), 500


@app.route("/api/certificates/export", methods=["GET"])
def export_certificates():
    try:
        records = get_certificates()
        rows = []
        reverse_map = {value: key for key, value in COLUMN_MAP.items()}
        for record in records:
            row = {"Certificate Type": record["certificate_type"]}
            for key in COLUMN_MAP.values():
                row[reverse_map[key]] = record.get(key)
            rows.append(row)

        output = BytesIO()
        with pd.ExcelWriter(output, engine="openpyxl") as writer:
            pd.DataFrame(rows).to_excel(
                writer, sheet_name="All Certificates", index=False
            )
            pd.DataFrame(
                [r for r in rows if r["Certificate Type"] == "API"]
            ).to_excel(writer, sheet_name="API Certificates", index=False)
            pd.DataFrame(
                [r for r in rows if r["Certificate Type"] == "Console"]
            ).to_excel(writer, sheet_name="Console Certificates", index=False)
        output.seek(0)
        filename = f"vcc_certificates_{datetime.utcnow():%Y%m%d_%H%M%S}.xlsx"
        return send_file(
            output,
            as_attachment=True,
            download_name=filename,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    except Exception as exc:
        app.logger.exception("Certificate export failed")
        return jsonify({"error": "Export failed", "details": str(exc)}), 500


HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VCC Certificate Expiry Dashboard</title>
<style>
:root { color-scheme: light; --blue:#155eef; --ink:#182230; --muted:#667085; --line:#e4e7ec; }
* { box-sizing:border-box; }
body { margin:0; font-family:Arial,Helvetica,sans-serif; color:var(--ink); background:#f7f8fa; }
main { max-width:1500px; margin:0 auto; padding:24px; }
header { display:flex; align-items:center; justify-content:space-between; gap:16px; flex-wrap:wrap; margin-bottom:20px; }
h1 { font-size:25px; margin:0 0 6px; }
.sub { color:var(--muted); font-size:13px; }
button,select,input { font:inherit; }
button { border:1px solid var(--line); border-radius:7px; background:white; padding:9px 13px; cursor:pointer; }
button.primary { background:var(--blue); color:white; border-color:var(--blue); }
.tabs { display:flex; gap:8px; margin:18px 0; }
.tabs button.active { background:#eaf1ff; border-color:#9dbbff; color:#174ea6; font-weight:700; }
.cards { display:grid; grid-template-columns:repeat(6,minmax(120px,1fr)); gap:12px; margin:16px 0; }
.card { background:white; border:1px solid var(--line); border-radius:10px; padding:15px; }
.card .label { color:var(--muted); font-size:12px; }
.card .number { font-size:27px; font-weight:700; margin-top:7px; }
.controls { display:flex; flex-wrap:wrap; gap:10px; margin:16px 0; }
input,select { background:white; border:1px solid var(--line); border-radius:7px; padding:10px; min-width:190px; }
.table-wrap { overflow:auto; background:white; border:1px solid var(--line); border-radius:10px; }
table { border-collapse:collapse; width:100%; min-width:950px; }
th,td { text-align:left; padding:11px 12px; border-bottom:1px solid var(--line); font-size:13px; white-space:nowrap; }
th { background:#f2f4f7; position:sticky; top:0; }
.status { display:inline-block; padding:4px 8px; border-radius:20px; font-size:12px; background:#eef2f6; }
.status.healthy { background:#dcfae6; color:#067647; }
.status.attention,.status.warning { background:#fef0c7; color:#93370d; }
.status.critical,.status.expired { background:#fee4e2; color:#b42318; }
.status.unknown { background:#eaecf0; color:#344054; }
#error { color:#b42318; margin:12px 0; white-space:pre-wrap; }
#count { color:var(--muted); font-size:13px; margin:10px 0; }
@media(max-width:1000px) { .cards { grid-template-columns:repeat(3,1fr); } }
@media(max-width:600px) { main { padding:14px; } .cards { grid-template-columns:repeat(2,1fr); } }
</style>
</head>
<body>
<main>
<header>
 <div><h1>VCC Certificate Expiry Dashboard</h1><div class="sub">API and Console certificate monitoring</div></div>
 <button class="primary" onclick="location.href='/api/certificates/export'">Export Excel</button>
</header>
<div class="tabs">
 <button id="apiTab" class="active" onclick="setType('API')">API Certificates</button>
 <button id="consoleTab" onclick="setType('Console')">Console Certificates</button>
</div>
<section class="cards">
 <div class="card"><div class="label">Total</div><div class="number" id="total">0</div></div>
 <div class="card"><div class="label">Healthy</div><div class="number" id="healthy">0</div></div>
 <div class="card"><div class="label">Attention</div><div class="number" id="attention">0</div></div>
 <div class="card"><div class="label">Warning</div><div class="number" id="warning">0</div></div>
 <div class="card"><div class="label">Critical</div><div class="number" id="critical">0</div></div>
 <div class="card"><div class="label">Expired</div><div class="number" id="expired">0</div></div>
</section>
<div class="controls">
 <input id="search" placeholder="Search cluster or URL" oninput="renderTable()">
 <select id="statusFilter" onchange="renderTable()">
  <option value="">All statuses</option><option>Healthy</option><option>Attention</option>
  <option>Warning</option><option>Critical</option><option>Expired</option><option>Unknown</option>
 </select>
 <button onclick="loadCertificates()">Refresh</button>
</div>
<div id="error"></div>
<div id="count"></div>
<div class="table-wrap">
<table>
<thead><tr>
 <th>Cluster Name</th><th>URL</th><th>Expire Year</th><th>Expire Month</th>
 <th>Expire Date</th><th>Days Left</th><th>Status</th><th>Last Checked UTC</th>
</tr></thead>
<tbody id="rows"><tr><td colspan="8">Loading...</td></tr></tbody>
</table>
</div>
</main>
<script>
let certificates = [];
let currentType = "API";

function setType(type) {
 currentType = type;
 document.getElementById("apiTab").classList.toggle("active", type === "API");
 document.getElementById("consoleTab").classList.toggle("active", type === "Console");
 renderTable();
}

function updateCards(records) {
 const count = s => records.filter(c => String(c.status || "").toLowerCase() === s).length;
 document.getElementById("total").textContent = records.length;
 ["healthy","attention","warning","critical","expired"].forEach(s => {
   document.getElementById(s).textContent = count(s);
 });
}

function escapeHtml(value) {
 return String(value ?? "").replace(/[&<>"']/g, c => ({
  "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
 }[c]));
}

function renderTable() {
 const records = certificates.filter(c => c.certificate_type === currentType);
 updateCards(records);
 const q = document.getElementById("search").value.toLowerCase();
 const status = document.getElementById("statusFilter").value.toLowerCase();
 const filtered = records.filter(c => {
  const text = `${c.cluster_name || ""} ${c.url || ""}`.toLowerCase();
  return text.includes(q) && (!status || String(c.status || "").toLowerCase() === status);
 });
 document.getElementById("count").textContent =
   `Showing ${filtered.length} of ${records.length} ${currentType} certificates`;
 const tbody = document.getElementById("rows");
 if (!filtered.length) {
  tbody.innerHTML = `<tr><td colspan="8">No ${currentType} certificates found.</td></tr>`;
  return;
 }
 tbody.innerHTML = filtered.map(c => {
  const cls = String(c.status || "unknown").toLowerCase().replace(/[^a-z]/g, "");
  return `<tr>
   <td>${escapeHtml(c.cluster_name)}</td>
   <td><a href="${escapeHtml(c.url)}" target="_blank" rel="noopener">${escapeHtml(c.url)}</a></td>
   <td>${escapeHtml(c.expire_year)}</td><td>${escapeHtml(c.expire_month)}</td>
   <td>${escapeHtml(c.expire_date)}</td><td>${escapeHtml(c.days_left)}</td>
   <td><span class="status ${cls}">${escapeHtml(c.status)}</span></td>
   <td>${escapeHtml(c.last_checked)}</td>
  </tr>`;
 }).join("");
}

async function loadCertificates() {
 const error = document.getElementById("error");
 error.textContent = "";
 try {
  const response = await fetch("/api/certificates", {cache:"no-store"});
  const data = await response.json();
  if (!response.ok) throw new Error(data.details || data.error || `HTTP ${response.status}`);
  if (!Array.isArray(data)) throw new Error("Unexpected API response: expected a JSON array.");
  certificates = data;
  renderTable();
 } catch (e) {
  error.textContent = `Unable to load certificates: ${e.message}`;
  document.getElementById("rows").innerHTML =
    '<tr><td colspan="8">Certificate data could not be loaded.</td></tr>';
 }
}
loadCertificates();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    # OpenShift sets PORT in some deployments; default to the Service target port.
    port = int(os.getenv("PORT", "8080"))
    app.run(host="0.0.0.0", port=port, debug=False)
