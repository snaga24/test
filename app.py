
import os
import hmac
import json
import urllib.request
from functools import wraps
from io import BytesIO

import pandas as pd
from flask import (
    Flask,
    jsonify,
    render_template_string,
    Response,
    request,
    send_file
)

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EXCEL_FILE = os.path.join(BASE_DIR, "clusters.xlsx")

# Set this to the GitHub RAW URL of the API certificate file.
# Supported formats: .xlsx, .xls, .csv, .json
GITHUB_API_FILE_URL = os.environ.get("GITHUB_API_FILE_URL", "").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()

APP_USER = os.environ.get("VCC_USER", "").strip()
APP_PASSWORD = os.environ.get("VCC_PASSWORD", "").strip()

REQUIRED_COLUMNS = [
    "Cluster Name",
    "URL",
    "Expire Year",
    "Expire Month",
    "Expire Date",
    "Days Left",
    "Status",
    "Last Checked UTC"
]


# =========================================================
# AUTHENTICATION
# =========================================================

def require_auth(function):
    @wraps(function)
    def decorated(*args, **kwargs):

        if APP_USER and APP_PASSWORD:
            auth = request.authorization

            valid = (
                auth is not None
                and hmac.compare_digest(
                    auth.username or "", APP_USER
                )
                and hmac.compare_digest(
                    auth.password or "", APP_PASSWORD
                )
            )

            if not valid:
                return Response(
                    "Authentication required",
                    401,
                    {
                        "WWW-Authenticate":
                        'Basic realm="VCC Certificate Monitoring"'
                    }
                )

        return function(*args, **kwargs)

    return decorated


# =========================================================
# DATA SOURCE VALIDATION AND LOADING
# =========================================================

def validate_dataframe(df, source_name):

    df.columns = [str(column).strip() for column in df.columns]

    missing = [column for column in REQUIRED_COLUMNS if column not in df.columns]

    if missing:
        raise ValueError(
            f"{source_name} file is missing columns: " + ", ".join(missing)
        )

    return df


def read_console_certificates():

    if not os.path.isfile(EXCEL_FILE):
        raise FileNotFoundError(f"Console Excel file not found: {EXCEL_FILE}")

    df = pd.read_excel(EXCEL_FILE, engine="openpyxl")
    return validate_dataframe(df, "Console")


def read_api_certificates():

    if not GITHUB_API_FILE_URL:
        raise ValueError("GITHUB_API_FILE_URL environment variable is not configured")

    headers = {"User-Agent": "VCC-Certificate-Monitor"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    req = urllib.request.Request(GITHUB_API_FILE_URL, headers=headers)

    with urllib.request.urlopen(req, timeout=30) as response:
        file_data = response.read()

    file_path = GITHUB_API_FILE_URL.split("?", 1)[0].lower()

    if file_path.endswith((".xlsx", ".xls")):
        df = pd.read_excel(BytesIO(file_data), engine="openpyxl")
    elif file_path.endswith(".csv"):
        df = pd.read_csv(BytesIO(file_data))
    elif file_path.endswith(".json"):
        payload = json.loads(file_data.decode("utf-8-sig"))
        if isinstance(payload, list):
            records = payload
        elif isinstance(payload, dict):
            records = payload.get("certificates", payload.get("data", []))
        else:
            raise ValueError("JSON must contain a list or a 'certificates'/'data' list")
        if not isinstance(records, list):
            raise ValueError("JSON 'certificates'/'data' value must be a list")
        df = pd.DataFrame(records)
    else:
        raise ValueError("Unsupported GitHub file type; use .xlsx, .xls, .csv or .json")

    return validate_dataframe(df, "API")


# =========================================================
# CLEAN EXCEL VALUES
# =========================================================

def clean(value):

    if pd.isna(value):
        return None

    if hasattr(value, "isoformat"):
        return value.isoformat()

    if hasattr(value, "item"):
        value = value.item()

    if isinstance(value, float) and value.is_integer():
        return int(value)

    if isinstance(value, (int, float)):
        return value

    return str(value).strip()


# =========================================================
# CONVERT BOTH SOURCES TO DASHBOARD JSON
# =========================================================

def convert_dataframe_to_certificates(df, certificate_type):

    results = []

    for index, row in df.iterrows():
        days_left = clean(row["Days Left"])
        if days_left is not None:
            try:
                days_left = int(float(days_left))
            except (ValueError, TypeError):
                days_left = None

        results.append({
            "id": f"{certificate_type}-{index + 1}",
            "cluster_name": clean(row["Cluster Name"]),
            "certificate_type": certificate_type,
            "url": clean(row["URL"]),
            "expire_year": clean(row["Expire Year"]),
            "expire_month": clean(row["Expire Month"]),
            "expire_date": clean(row["Expire Date"]),
            "days_left": days_left,
            "status": clean(row["Status"]) or "Unknown",
            "last_checked": clean(row["Last Checked UTC"]),
            "error": None
        })

    return results


def get_certificates():

    results = []
    errors = []

    # Console certificates come from the local clusters.xlsx file.
    try:
        console_df = read_console_certificates()
        results.extend(convert_dataframe_to_certificates(console_df, "Console"))
    except Exception as exc:
        app.logger.exception("Console certificate loading failed")
        errors.append("Console: " + str(exc))

    # API certificates come from the configured GitHub raw file URL.
    try:
        api_df = read_api_certificates()
        results.extend(convert_dataframe_to_certificates(api_df, "API"))
    except Exception as exc:
        app.logger.exception("GitHub API certificate loading failed")
        errors.append("API: " + str(exc))

    return results, errors


# =========================================================
# DASHBOARD HTML
# =========================================================

HTML = r"""
<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>VCC Certificate Monitoring</title>

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    background: #080f1d;
    color: #e5edf8;
    font-family: Arial, Helvetica, sans-serif;
}

.main {
    padding: 25px 30px;
}

h1 {
    font-size: 36px;
    margin: 0 0 7px;
}

.description {
    color: #aab9cc;
    font-size: 18px;
}

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 20px;
}

button {
    cursor: pointer;
}

button:focus-visible,
input:focus,
select:focus {
    outline: 2px solid #3287ff;
    outline-offset: 2px;
}

.cards {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 14px;
    margin-top: 35px;
}

.card {
    background: #101e31;
    border: 1px solid #304963;
    border-radius: 11px;
    padding: 20px;
    color: inherit;
    text-align: left;
    width: 100%;
}

.card:hover {
    border-color: #3287ff;
}

.card.selected {
    border: 2px solid #3287ff;
    background: #152b48;
}

.card-label {
    color: #b8c8d9;
    font-size: 14px;
    margin-bottom: 14px;
}

.card-value {
    font-size: 34px;
    font-weight: bold;
}

.panel {
    background: #101e31;
    border: 1px solid #304963;
    border-radius: 12px;
    padding: 22px;
    margin-top: 30px;
}

.panel h2 {
    margin-top: 0;
    font-size: 26px;
}

.tabs {
    display: flex;
    gap: 30px;
    border-bottom: 1px solid #304963;
    margin-bottom: 22px;
}

.tab {
    background: none;
    border: none;
    color: #b8c8d9;
    padding: 14px 5px;
    font-size: 17px;
}

.tab.active {
    color: #59a3ff;
    border-bottom: 4px solid #3287ff;
    font-weight: bold;
}

.toolbar {
    display: flex;
    gap: 12px;
    margin-bottom: 20px;
    flex-wrap: wrap;
    align-items: center;
}

input, select {
    background: #0b1829;
    border: 1px solid #38516d;
    color: #e5edf8;
    padding: 13px;
    border-radius: 8px;
    font-size: 14px;
}

.search {
    width: 350px;
    max-width: 100%;
}

.primary {
    background: #0759db;
    border: none;
    color: white;
    padding: 13px 20px;
    border-radius: 8px;
    font-weight: bold;
}

.secondary {
    background: #223b56;
    color: white;
    border: 1px solid #45617d;
    padding: 11px 15px;
    border-radius: 7px;
}

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 1050px;
}

th {
    background: #192c43;
    text-align: left;
    padding: 15px 12px;
    white-space: nowrap;
    font-size: 13px;
}

td {
    padding: 15px 12px;
    border-bottom: 1px solid #2b4058;
    font-size: 13px;
}

tr:hover td {
    background: #15283e;
}

.url {
    color: #62adff;
    overflow-wrap: anywhere;
}

.badge {
    display: inline-block;
    padding: 7px 12px;
    border-radius: 8px;
    font-weight: bold;
    white-space: nowrap;
}

.Healthy {
    background: #104e2b;
    color: #85f3a8;
}

.Attention {
    background: #163e66;
    color: #8fc9ff;
}

.Warning {
    background: #645115;
    color: #ffe082;
}

.Critical {
    background: #663c0b;
    color: #ffbb65;
}

.Urgent,
.Expired,
.ExpiresToday {
    background: #672027;
    color: #ff9999;
}

.Unknown {
    background: #374151;
    color: #d1d5db;
}

.sortable {
    cursor: pointer;
    user-select: none;
}

.sort-indicator {
    color: #59a3ff;
    margin-left: 5px;
}

.filter-info {
    color: #8fc9ff;
    margin-bottom: 14px;
    font-size: 13px;
}

.clear-filter {
    background: transparent;
    border: 1px solid #45617d;
    color: #8fc9ff;
    padding: 6px 10px;
    border-radius: 6px;
    margin-left: 10px;
}

.hidden {
    display: none !important;
}

.muted {
    color: #aab9cc;
    margin-top: 18px;
    font-size: 13px;
}

@media (max-width: 1100px) {

    .cards {
        grid-template-columns: repeat(3, 1fr);
    }

}

@media (max-width: 700px) {

    .main {
        padding: 20px 15px;
    }

    .cards {
        grid-template-columns: repeat(2, 1fr);
    }

    h1 {
        font-size: 27px;
    }

}

</style>

</head>

<body>

<main class="main">

    <section>

        <div class="header">

            <div>

                <h1>VCC Certificate Expire</h1>

                <div class="description">
                    Volvo Cars | OpenShift Certificate Monitoring
                </div>

            </div>

            <button class="primary" onclick="loadCertificates()">
                Refresh Data
            </button>

        </div>


        <!-- SUMMARY CARDS -->

        <div class="cards">

            <button class="card" onclick="selectCard('all', this)">

                <div class="card-label">Total Clusters</div>

                <div class="card-value" id="totalClusters">0</div>

            </button>

            <button class="card" onclick="selectCard('all', this)">

                <div class="card-label">Total Endpoints</div>

                <div class="card-value" id="totalEndpoints">0</div>

            </button>

            <button class="card" onclick="selectCard('Healthy', this)">

                <div class="card-label">Healthy</div>

                <div class="card-value" id="healthy">0</div>

            </button>

            <button class="card" onclick="selectCard('expiring30', this)">

                <div class="card-label">Expiring ≤30 Days</div>

                <div class="card-value" id="expiring30">0</div>

            </button>

            <button class="card" onclick="selectCard('expiring15', this)">

                <div class="card-label">Expiring ≤15 Days</div>

                <div class="card-value" id="expiring15">0</div>

            </button>

            <button class="card" onclick="selectCard('Expired', this)">

                <div class="card-label">Expired</div>

                <div class="card-value" id="expired">0</div>

            </button>

        </div>


        <!-- CERTIFICATE TABLE -->

        <div class="panel">

            <h2>Certificate Monitoring</h2>

            <div class="tabs">

                <button class="tab active" id="apiTab"
                    onclick="changeTab('API')">
                    API Certificates
                </button>

                <button class="tab" id="consoleTab"
                    onclick="changeTab('Console')">
                    Console Certificates
                </button>

            </div>


            <div class="toolbar">

                <input
                    class="search"
                    id="search"
                    placeholder="Search clusters"
                    oninput="renderTable()"
                >

                <select id="statusFilter" onchange="renderTable()">

                    <option value="">All Statuses</option>
                    <option>Healthy</option>
                    <option>Attention</option>
                    <option>Warning</option>
                    <option>Critical</option>
                    <option>Urgent</option>
                    <option>Expires Today</option>
                    <option>Expired</option>
                    <option>Unknown</option>

                </select>

                <button class="secondary"
                    onclick="window.location.href='/api/certificates/export'">
                    Download Excel
                </button>

            </div>


            <div id="filterInfo" class="filter-info hidden">

                <span id="filterText"></span>

                <button class="clear-filter"
                    onclick="clearCardFilter()">
                    Clear Filter
                </button>

            </div>


            <div class="table-wrap">

                <table>

                    <thead>

                        <tr>

                            <th>Cluster Name</th>
                            <th>URL</th>
                            <th>Expire Year</th>
                            <th>Expire Month</th>
                            <th>Expire Date</th>

                            <th class="sortable" onclick="toggleDaysSort()">
                                Days Left
                                <span class="sort-indicator"
                                    id="sortIndicator">▲</span>
                            </th>

                            <th>Status</th>
                            <th>Last Checked UTC</th>

                        </tr>

                    </thead>

                    <tbody id="certificateTable"></tbody>

                </table>

            </div>

            <div class="muted" id="lastUpdated">
                Loading certificate data...
            </div>

        </div>

    </section>

</main>


<script>

let certificates = [];

let currentType = "API";

let selectedCardFilter = "all";

let sortAscending = true;

let showingAllTypes = false;


// ========================================================
// TABS
// ========================================================

function changeTab(type) {

    currentType = type;

    showingAllTypes = false;

    selectedCardFilter = "all";

    document.querySelectorAll(".card").forEach(card => {
        card.classList.remove("selected");
    });

    document.getElementById("apiTab")
        .classList.toggle("active", type === "API");

    document.getElementById("consoleTab")
        .classList.toggle("active", type === "Console");

    renderTable();

}


// ========================================================
// SUMMARY CARD FILTERS
// ========================================================

function selectCard(filter, element) {

    selectedCardFilter = filter;

    showingAllTypes = true;

    document.querySelectorAll(".card").forEach(card => {
        card.classList.remove("selected");
    });

    element.classList.add("selected");

    document.getElementById("search").value = "";

    document.getElementById("statusFilter").value = "";

    renderTable();

    document.querySelector(".panel").scrollIntoView({
        behavior: "smooth",
        block: "start"
    });

}


function clearCardFilter() {

    selectedCardFilter = "all";

    showingAllTypes = false;

    document.querySelectorAll(".card").forEach(card => {
        card.classList.remove("selected");
    });

    document.getElementById("search").value = "";

    document.getElementById("statusFilter").value = "";

    renderTable();

}


// ========================================================
// SORT
// ========================================================

function toggleDaysSort() {

    sortAscending = !sortAscending;

    document.getElementById("sortIndicator").textContent =
        sortAscending ? "▲" : "▼";

    renderTable();

}


// ========================================================
// SAFE TABLE CELL
// ========================================================

function textCell(row, value) {

    const cell = document.createElement("td");

    cell.textContent = value ?? "-";

    row.appendChild(cell);

    return cell;

}


// ========================================================
// LOAD CERTIFICATES
// ========================================================

async function loadCertificates() {

    const lastUpdated = document.getElementById("lastUpdated");

    lastUpdated.textContent = "Loading certificate data...";

    try {

        const response = await fetch("/api/certificates");

        if (!response.ok) {

            const error = await response.json().catch(() => ({}));

            throw new Error(
                error.error || "Unable to load certificates"
            );

        }

        const result = await response.json();

        certificates = Array.isArray(result) ? result : (result.certificates || []);

        updateCards();

        renderTable();

        if (result.errors && result.errors.length > 0) {
            lastUpdated.textContent =
                "Data loaded with source errors: " + result.errors.join(" | ");
            console.error("Certificate source errors:", result.errors);
        } else {
            lastUpdated.textContent =
                "Data loaded: " + new Date().toLocaleString();
        }

    } catch (error) {

        lastUpdated.textContent = "Error: " + error.message;

        console.error(error);

    }

}


// ========================================================
// UPDATE SUMMARY CARDS
// ========================================================

function updateCards() {

    const clusters = new Set(
        certificates.map(c => c.cluster_name).filter(Boolean)
    );

    document.getElementById("totalClusters").textContent =
        clusters.size;

    document.getElementById("totalEndpoints").textContent =
        certificates.length;

    document.getElementById("healthy").textContent =
        certificates.filter(c => c.status === "Healthy").length;

    document.getElementById("expiring30").textContent =
        certificates.filter(c =>
            c.days_left !== null &&
            c.days_left >= 0 &&
            c.days_left <= 30
        ).length;

    document.getElementById("expiring15").textContent =
        certificates.filter(c =>
            c.days_left !== null &&
            c.days_left >= 0 &&
            c.days_left <= 15
        ).length;

    document.getElementById("expired").textContent =
        certificates.filter(c => c.status === "Expired").length;

}


// ========================================================
// RENDER TABLE
// ========================================================

function renderTable() {

    const tbody = document.getElementById("certificateTable");

    tbody.replaceChildren();

    const search = document.getElementById("search")
        .value.toLowerCase();

    const status = document.getElementById("statusFilter").value;

    let filtered = certificates.filter(c => {

        const matchesType =
            showingAllTypes ||
            c.certificate_type === currentType;

        const matchesSearch =
            String(c.cluster_name || "")
                .toLowerCase()
                .includes(search);

        const matchesStatus =
            !status || c.status === status;

        let matchesCard = true;

        if (selectedCardFilter === "Healthy") {
            matchesCard = c.status === "Healthy";
        }

        if (selectedCardFilter === "Expired") {
            matchesCard = c.status === "Expired";
        }

        if (selectedCardFilter === "expiring30") {
            matchesCard =
                c.days_left !== null &&
                c.days_left >= 0 &&
                c.days_left <= 30;
        }

        if (selectedCardFilter === "expiring15") {
            matchesCard =
                c.days_left !== null &&
                c.days_left >= 0 &&
                c.days_left <= 15;
        }

        return (
            matchesType &&
            matchesSearch &&
            matchesStatus &&
            matchesCard
        );

    });


    // Sort by Days Left

    filtered.sort((a, b) => {

        const aUnknown = a.days_left === null;
        const bUnknown = b.days_left === null;

        if (aUnknown && bUnknown) return 0;

        if (aUnknown) return 1;

        if (bUnknown) return -1;

        return sortAscending
            ? a.days_left - b.days_left
            : b.days_left - a.days_left;

    });


    // Filter information

    const filterInfo = document.getElementById("filterInfo");

    if (showingAllTypes) {

        filterInfo.classList.remove("hidden");

        let label = "All Endpoints";

        if (selectedCardFilter === "Healthy") {
            label = "Healthy Certificates";
        }

        if (selectedCardFilter === "Expired") {
            label = "Expired Certificates";
        }

        if (selectedCardFilter === "expiring30") {
            label = "Certificates Expiring Within 30 Days";
        }

        if (selectedCardFilter === "expiring15") {
            label = "Certificates Expiring Within 15 Days";
        }

        document.getElementById("filterText").textContent =
            label + " | API + Console | " +
            filtered.length + " matching endpoints";

    } else {

        filterInfo.classList.add("hidden");

    }


    // Display rows

    filtered.forEach(c => {

        const row = document.createElement("tr");

        textCell(row, c.cluster_name);

        const urlCell = textCell(row, c.url);

        urlCell.className = "url";

        textCell(row, c.expire_year);

        textCell(row, c.expire_month);

        textCell(row, c.expire_date);

        textCell(row, c.days_left);

        const statusCell = document.createElement("td");

        const badge = document.createElement("span");

        const statusClass = String(c.status || "Unknown")
            .replace(/[^a-zA-Z]/g, "");

        badge.className = "badge " + statusClass;

        badge.textContent = c.status || "Unknown";

        statusCell.appendChild(badge);

        row.appendChild(statusCell);

        textCell(row, c.last_checked);

        if (c.error) {
            row.title = c.error;
        }

        tbody.appendChild(row);

    });


    // Empty result

    if (filtered.length === 0) {

        const row = document.createElement("tr");

        const cell = document.createElement("td");

        cell.colSpan = 8;

        cell.textContent = "No matching certificates found.";

        row.appendChild(cell);

        tbody.appendChild(row);

    }

}


// ========================================================
// INITIAL LOAD
// ========================================================

loadCertificates();

</script>

</body>
</html>
"""


# =========================================================
# HOME PAGE
# =========================================================

@app.route("/")
@require_auth
def home():

    return render_template_string(HTML)


# =========================================================
# CERTIFICATE API
# =========================================================

@app.route("/api/certificates")
@require_auth
def api_certificates():

    results, errors = get_certificates()

    if not results and errors:
        return jsonify({"error": "Unable to load certificate data", "details": errors}), 502

    return jsonify({"certificates": results, "errors": errors})


# =========================================================
# DOWNLOAD COMBINED EXCEL
# =========================================================

@app.route("/api/certificates/export")
@require_auth
def export_certificates():

    try:
        certificates, errors = get_certificates()

        if not certificates:
            return jsonify({"error": "No certificate data available", "details": errors}), 500

        export_rows = []
        for cert in certificates:
            export_rows.append({
                "Certificate Type": cert["certificate_type"],
                "Cluster Name": cert["cluster_name"],
                "URL": cert["url"],
                "Expire Year": cert["expire_year"],
                "Expire Month": cert["expire_month"],
                "Expire Date": cert["expire_date"],
                "Days Left": cert["days_left"],
                "Status": cert["status"],
                "Last Checked UTC": cert["last_checked"]
            })

        output = BytesIO()
        df = pd.DataFrame(export_rows)

        with pd.ExcelWriter(output, engine="openpyxl") as writer:
            df.to_excel(writer, index=False, sheet_name="Certificates")

        output.seek(0)
        return send_file(
            output,
            as_attachment=True,
            download_name="VCC_Certificate_Report.xlsx",
            mimetype=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            )
        )

    except Exception as exc:
        app.logger.exception("Unable to export certificates")
        return jsonify({"error": str(exc)}), 500


# =========================================================
# HEALTH CHECK
# =========================================================

@app.route("/api/health")
def health():

    return jsonify({
        "status": "running",
        "console_source": "Local Excel",
        "excel_file": os.path.basename(EXCEL_FILE),
        "excel_exists": os.path.isfile(EXCEL_FILE),
        "api_source_configured": bool(GITHUB_API_FILE_URL),
        "database": False
    })


# =========================================================
# START APPLICATION
# =========================================================

if __name__ == "__main__":

    port = int(os.environ.get("PORT", "8080"))

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )
