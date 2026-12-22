import os
import io
import ssl
import socket
import sqlite3
import threading
import time
import ipaddress
import hmac
from datetime import datetime, timezone
from urllib.parse import urlparse
from functools import wraps

import pandas as pd
from flask import (
    Flask,
    request,
    jsonify,
    render_template_string,
    send_file,
    Response
)
from cryptography import x509


# ============================================================
# VCC CERTIFICATE EXPIRE
# Volvo Cars OpenShift Certificate Monitoring
# Flask + SQLite + HTML + CSS + JavaScript
# ============================================================


app = Flask(__name__)

DATABASE = os.environ.get(
    "VCC_DB_PATH",
    "vcc_certificates.db"
)

CHECK_INTERVAL_HOURS = 6
CHECK_INTERVAL_SECONDS = CHECK_INTERVAL_HOURS * 3600

SOCKET_TIMEOUT = 8

APP_USER = os.environ.get("VCC_USER", "")
APP_PASSWORD = os.environ.get("VCC_PASSWORD", "")

# Set to comma-separated approved DNS suffixes for deployment.
# Example: .example.internal,.example.com
ALLOWED_HOST_SUFFIXES = [
    item.strip().lower()
    for item in os.environ.get(
        "VCC_ALLOWED_HOST_SUFFIXES", ""
    ).split(",")
    if item.strip()
]

refresh_lock = threading.Lock()
refresh_state_lock = threading.Lock()

refresh_state = {
    "running": False,
    "total": 0,
    "completed": 0,
    "current": "",
    "finished": False,
    "error": None,
    "started_at": None,
    "finished_at": None
}


# ============================================================
# AUTHENTICATION
# ============================================================


def require_auth(function):

    @wraps(function)
    def decorated(*args, **kwargs):

        if APP_USER and APP_PASSWORD:

            auth = request.authorization

            valid = (
                auth is not None
                and hmac.compare_digest(
                    auth.username or "",
                    APP_USER
                )
                and hmac.compare_digest(
                    auth.password or "",
                    APP_PASSWORD
                )
            )

            if not valid:

                return Response(
                    "Authentication required",
                    401,
                    {
                        "WWW-Authenticate":
                        'Basic realm="VCC Certificate Expire"'
                    }
                )

        return function(*args, **kwargs)

    return decorated


# ============================================================
# DATABASE
# ============================================================


def get_connection():

    conn = sqlite3.connect(
        DATABASE,
        timeout=30
    )

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")

    return conn


def initialize_database():

    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS clusters (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cluster_name TEXT NOT NULL,
                certificate_type TEXT NOT NULL,
                endpoint_url TEXT NOT NULL,
                UNIQUE(cluster_name, certificate_type)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS certificate_results (
                cluster_id INTEGER PRIMARY KEY,
                expiry_date TEXT,
                error TEXT,
                checked_at TEXT,
                FOREIGN KEY(cluster_id)
                    REFERENCES clusters(id)
                    ON DELETE CASCADE
            )
        """)


initialize_database()


# ============================================================
# URL VALIDATION
# ============================================================


def validate_url(url):

    url = str(url).strip()

    parsed = urlparse(url)

    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS URLs are supported")

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid hostname")

    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not allowed")

    if parsed.fragment:
        raise ValueError("URL fragments are not allowed")

    try:
        port = parsed.port or 443
    except ValueError:
        raise ValueError("Invalid port")

    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")

    hostname = hostname.lower().rstrip(".")

    if hostname == "localhost":
        raise ValueError("Localhost is not allowed")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError("Use a DNS hostname, not an IP address")

    if ALLOWED_HOST_SUFFIXES:

        approved = any(
            hostname == suffix.lstrip(".")
            or hostname.endswith(
                "." + suffix.lstrip(".")
            )
            for suffix in ALLOWED_HOST_SUFFIXES
        )

        if not approved:
            raise ValueError(
                "Hostname is not in the approved domain list"
            )

    return url


# ============================================================
# CLUSTER MANAGEMENT
# ============================================================


def save_cluster(name, cert_type, url):

    name = str(name).strip()

    if not name:
        raise ValueError("Cluster name is required")

    if cert_type not in ("API", "Console"):
        raise ValueError("Invalid certificate type")

    url = validate_url(url)

    with get_connection() as conn:

        existing = conn.execute("""
            SELECT id, endpoint_url
            FROM clusters
            WHERE cluster_name = ?
              AND certificate_type = ?
        """, (name, cert_type)).fetchone()

        if existing:

            conn.execute("""
                UPDATE clusters
                SET endpoint_url = ?
                WHERE id = ?
            """, (
                url,
                existing["id"]
            ))

            if existing["endpoint_url"] != url:

                conn.execute("""
                    DELETE FROM certificate_results
                    WHERE cluster_id = ?
                """, (existing["id"],))

        else:

            conn.execute("""
                INSERT INTO clusters (
                    cluster_name,
                    certificate_type,
                    endpoint_url
                )
                VALUES (?, ?, ?)
            """, (
                name,
                cert_type,
                url
            ))


def load_clusters():

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT
                id,
                cluster_name,
                certificate_type,
                endpoint_url
            FROM clusters
            ORDER BY cluster_name, certificate_type
        """).fetchall()

    return [dict(row) for row in rows]


def delete_cluster(cluster_id):

    with get_connection() as conn:

        cursor = conn.execute("""
            DELETE FROM clusters
            WHERE id = ?
        """, (cluster_id,))

        return cursor.rowcount > 0


# ============================================================
# SSL/TLS CERTIFICATE COLLECTION
# ============================================================


def get_certificate_expiry(url):

    parsed = urlparse(validate_url(url))

    hostname = parsed.hostname
    port = parsed.port or 443

    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_CLIENT
    )

    # Read certificate metadata even when the certificate
    # is expired or signed by an internal CA.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection(
        (hostname, port),
        timeout=SOCKET_TIMEOUT
    ) as raw_socket:

        with context.wrap_socket(
            raw_socket,
            server_hostname=hostname
        ) as tls_socket:

            tls_socket.settimeout(SOCKET_TIMEOUT)

            certificate_der = tls_socket.getpeercert(
                binary_form=True
            )

    if not certificate_der:
        raise ValueError("Server did not present a certificate")

    certificate = x509.load_der_x509_certificate(
        certificate_der
    )

    expiry = certificate.not_valid_after_utc

    return expiry.isoformat()


def check_certificate(cluster):

    checked_at = datetime.now(
        timezone.utc
    ).isoformat()

    expiry_date = None
    error = None

    try:

        expiry_date = get_certificate_expiry(
            cluster["endpoint_url"]
        )

    except Exception as exc:

        error = (
            f"{type(exc).__name__}: {exc}"
        )

    with get_connection() as conn:

        conn.execute("""
            INSERT OR REPLACE INTO certificate_results (
                cluster_id,
                expiry_date,
                error,
                checked_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            cluster["id"],
            expiry_date,
            error,
            checked_at
        ))

    return {
        "expiry_date": expiry_date,
        "error": error,
        "checked_at": checked_at
    }


# ============================================================
# REFRESH STATE
# ============================================================


def update_refresh_state(**values):

    with refresh_state_lock:

        refresh_state.update(values)


def get_refresh_state():

    with refresh_state_lock:

        state = refresh_state.copy()

    total = state["total"]
    completed = state["completed"]

    if total > 0:

        percentage = round(
            completed * 100 / total
        )

    elif state["finished"] and not state["error"]:

        percentage = 100

    else:

        percentage = 0

    state["percentage"] = percentage

    return state


# ============================================================
# CERTIFICATE REFRESH
# ============================================================


def refresh_worker(force=True):

    try:

        clusters = load_clusters()

        if not force:

            now = datetime.now(timezone.utc)

            with get_connection() as conn:

                previous = {
                    row["cluster_id"]: row["checked_at"]
                    for row in conn.execute("""
                        SELECT cluster_id, checked_at
                        FROM certificate_results
                    """)
                }

            due_clusters = []

            for cluster in clusters:

                last_checked = previous.get(
                    cluster["id"]
                )

                due = not last_checked

                if not due:

                    try:

                        previous_time = datetime.fromisoformat(
                            last_checked
                        )

                        elapsed = (
                            now - previous_time
                        ).total_seconds()

                        due = elapsed >= CHECK_INTERVAL_SECONDS

                    except Exception:

                        due = True

                if due:
                    due_clusters.append(cluster)

            clusters = due_clusters

        total = len(clusters)

        update_refresh_state(
            total=total,
            completed=0
        )

        for index, cluster in enumerate(
            clusters,
            start=1
        ):

            update_refresh_state(
                current=(
                    f"{cluster['cluster_name']} "
                    f"({cluster['certificate_type']})"
                )
            )

            try:

                check_certificate(cluster)

            except Exception:

                app.logger.exception(
                    "Certificate check failed for %s",
                    cluster["cluster_name"]
                )

            update_refresh_state(
                completed=index
            )

    except Exception as exc:

        app.logger.exception(
            "Certificate refresh failed"
        )

        update_refresh_state(
            error=str(exc)
        )

    finally:

        update_refresh_state(
            running=False,
            finished=True,
            current="",
            finished_at=datetime.now(
                timezone.utc
            ).isoformat()
        )

        refresh_lock.release()


def start_refresh(force=True):

    acquired = refresh_lock.acquire(
        blocking=False
    )

    if not acquired:
        return False

    update_refresh_state(
        running=True,
        total=0,
        completed=0,
        current="Preparing certificate checks...",
        finished=False,
        error=None,
        started_at=datetime.now(
            timezone.utc
        ).isoformat(),
        finished_at=None
    )

    worker = threading.Thread(
        target=refresh_worker,
        args=(force,),
        daemon=True
    )

    worker.start()

    return True


# ============================================================
# BACKGROUND MONITORING
# ============================================================


def background_monitor():

    while True:

        try:

            start_refresh(force=False)

        except Exception:

            app.logger.exception(
                "Background monitoring error"
            )

        time.sleep(300)


# ============================================================
# CERTIFICATE STATUS
# ============================================================


def calculate_status(days):

    if days is None:
        return "Unknown"

    if days < 0:
        return "Expired"

    if days == 0:
        return "Expires Today"

    if days <= 15:
        return "Urgent"

    if days <= 30:
        return "Critical"

    if days <= 60:
        return "Warning"

    if days <= 90:
        return "Attention"

    return "Healthy"


# ============================================================
# DASHBOARD DATA
# ============================================================


def certificate_data():

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT
                c.id,
                c.cluster_name,
                c.certificate_type,
                c.endpoint_url,
                r.expiry_date,
                r.error,
                r.checked_at
            FROM clusters c
            LEFT JOIN certificate_results r
                ON c.id = r.cluster_id
            ORDER BY c.cluster_name
        """).fetchall()

    results = []

    today = datetime.now(
        timezone.utc
    ).date()

    for row in rows:

        row = dict(row)

        expiry_year = None
        expiry_month = None
        expiry_day = None
        days_left = None

        if row["expiry_date"]:

            try:

                expiry = datetime.fromisoformat(
                    row["expiry_date"]
                )

                expiry_year = expiry.year

                expiry_month = expiry.strftime("%B")

                expiry_day = expiry.day

                days_left = (
                    expiry.date() - today
                ).days

            except Exception:
                pass

        checked_at = row["checked_at"]

        if checked_at:

            try:

                checked_at = datetime.fromisoformat(
                    checked_at
                ).strftime("%Y-%m-%d %H:%M")

            except Exception:
                pass

        results.append({
            "id": row["id"],
            "cluster_name": row["cluster_name"],
            "certificate_type": row["certificate_type"],
            "url": row["endpoint_url"],
            "expire_year": expiry_year,
            "expire_month": expiry_month,
            "expire_date": expiry_day,
            "days_left": days_left,
            "status": calculate_status(days_left),
            "last_checked": checked_at,
            "error": row["error"]
        })

    return results


# ============================================================
# REST APIs
# ============================================================


@app.route("/api/certificates")
@require_auth
def api_certificates():

    return jsonify(
        certificate_data()
    )


@app.route("/api/clusters", methods=["GET"])
@require_auth
def api_clusters():

    return jsonify(
        load_clusters()
    )


@app.route("/api/clusters", methods=["POST"])
@require_auth
def api_add_cluster():

    data = request.get_json(
        silent=True
    ) or {}

    try:

        save_cluster(
            data.get("cluster_name", ""),
            data.get("certificate_type", ""),
            data.get("endpoint_url", "")
        )

        return jsonify({
            "message": "Cluster saved successfully"
        })

    except ValueError as exc:

        return jsonify({
            "error": str(exc)
        }), 400


@app.route(
    "/api/clusters/<int:cluster_id>",
    methods=["DELETE"]
)
@require_auth
def api_delete_cluster(cluster_id):

    deleted = delete_cluster(cluster_id)

    if not deleted:

        return jsonify({
            "error": "Cluster not found"
        }), 404

    return jsonify({
        "message": "Cluster deleted successfully"
    })


# ============================================================
# REFRESH APIs
# ============================================================


@app.route(
    "/api/certificates/refresh",
    methods=["POST"]
)
@require_auth
def api_refresh():

    started = start_refresh(
        force=True
    )

    if not started:

        return jsonify({
            "message": "Certificate refresh already running"
        }), 409

    return jsonify({
        "message": "Certificate refresh started"
    }), 202


@app.route(
    "/api/certificates/refresh/status"
)
@require_auth
def api_refresh_status():

    return jsonify(
        get_refresh_state()
    )


# ============================================================
# EXCEL IMPORT
# ============================================================


@app.route(
    "/api/clusters/import",
    methods=["POST"]
)
@require_auth
def import_excel():

    uploaded_file = request.files.get(
        "file"
    )

    if not uploaded_file:

        return jsonify({
            "error": "No Excel file uploaded"
        }), 400

    try:

        excel = pd.ExcelFile(
            uploaded_file
        )

        if len(excel.sheet_names) < 2:

            raise ValueError(
                "Excel must contain two sheets"
            )

        saved = 0
        errors = []

        sources = [
            (0, "Console", "consoleurl"),
            (1, "API", "apiurl")
        ]

        for sheet_index, cert_type, url_column in sources:

            df = pd.read_excel(
                excel,
                sheet_name=sheet_index
            )

            df.columns = [
                str(column)
                .strip()
                .lower()
                .replace(" ", "")
                for column in df.columns
            ]

            required = {
                "clustername",
                url_column
            }

            if not required.issubset(
                df.columns
            ):

                raise ValueError(
                    f"Invalid columns in {cert_type} sheet"
                )

            for index, row in df.iterrows():

                name = row["clustername"]
                url = row[url_column]

                if pd.isna(name) or pd.isna(url):
                    continue

                try:

                    save_cluster(
                        name,
                        cert_type,
                        url
                    )

                    saved += 1

                except Exception as exc:

                    errors.append(
                        f"{cert_type} row {index + 2}: {exc}"
                    )

        return jsonify({
            "saved": saved,
            "errors": errors
        })

    except Exception as exc:

        return jsonify({
            "error": str(exc)
        }), 400


# ============================================================
# EXCEL EXPORT
# ============================================================


@app.route("/api/certificates/export")
@require_auth
def export_excel():

    data = certificate_data()

    output = io.BytesIO()

    columns = {
        "cluster_name": "Cluster Name",
        "url": "URL",
        "expire_year": "Expire Year",
        "expire_month": "Expire Month",
        "expire_date": "Expire Date",
        "days_left": "Days Left",
        "status": "Status",
        "last_checked": "Last Checked UTC"
    }

    with pd.ExcelWriter(
        output,
        engine="openpyxl"
    ) as writer:

        for cert_type in (
            "API",
            "Console"
        ):

            subset = [
                row
                for row in data
                if row["certificate_type"] == cert_type
            ]

            df = pd.DataFrame(
                subset
            )

            if df.empty:

                df = pd.DataFrame(
                    columns=columns.keys()
                )

            df = df[
                list(columns.keys())
            ]

            df = df.rename(
                columns=columns
            )

            df.to_excel(
                writer,
                sheet_name=f"{cert_type} Certificates",
                index=False
            )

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


# ============================================================
# HTML + CSS + JAVASCRIPT
# ============================================================


HTML = """
<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width, initial-scale=1.0">

<title>VCC Certificate Expire</title>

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

.sidebar {
    width: 255px;
    height: 100vh;
    position: fixed;
    background: #070e1b;
    padding: 28px 12px;
    border-right: 1px solid #182b44;
}

.logo {
    font-size: 29px;
    font-weight: bold;
    padding: 8px 16px;
}

.subtitle {
    font-size: 14px;
    color: #aab9cc;
    padding-left: 16px;
    margin-bottom: 42px;
}

.nav {
    display: block;
    width: 100%;
    padding: 16px;
    margin-bottom: 12px;
    background: transparent;
    color: #e5edf8;
    border: 0;
    border-radius: 9px;
    text-align: left;
    font-size: 17px;
    cursor: pointer;
}

.nav:hover {
    background: #142b49;
}

.nav.active {
    background: #0754c8;
    color: white;
}

.main {
    margin-left: 255px;
    padding: 25px 30px;
}

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    flex-wrap: wrap;
}

h1 {
    font-size: 36px;
    margin: 0 0 7px;
}

.description {
    color: #aab9cc;
    font-size: 18px;
}

button {
    cursor: pointer;
}

button:disabled {
    opacity: 0.6;
    cursor: not-allowed;
}

.primary {
    background: #0759db;
    border: none;
    color: white;
    padding: 14px 22px;
    border-radius: 9px;
    font-size: 15px;
    font-weight: bold;
}

.primary:hover {
    background: #146bec;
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
    cursor: pointer;
    transition: transform 0.2s, border-color 0.2s;
    text-align: left;
    color: inherit;
    font-family: inherit;
    width: 100%;
}

.card:hover {
    transform: translateY(-3px);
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

input:focus, select:focus, button:focus-visible {
    outline: 2px solid #3287ff;
    outline-offset: 2px;
}

.search {
    width: 350px;
    max-width: 100%;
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

.Urgent, .Expired, .ExpiresToday {
    background: #672027;
    color: #ff9999;
}

.Unknown {
    background: #374151;
    color: #d1d5db;
}

.hidden {
    display: none !important;
}

.form-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 15px;
    margin-bottom: 20px;
}

.form-grid input,
.form-grid select {
    width: 100%;
}

label {
    display: block;
    color: #b8c8d9;
    margin-bottom: 8px;
}

.secondary {
    background: #223b56;
    color: white;
    border: 1px solid #45617d;
    padding: 11px 15px;
    border-radius: 7px;
}

.danger {
    background: #74252d;
    color: white;
    border: none;
    padding: 9px 13px;
    border-radius: 7px;
}

.message {
    margin-top: 15px;
    color: #85f3a8;
    white-space: pre-wrap;
}

.muted {
    color: #aab9cc;
    margin-top: 18px;
    font-size: 13px;
}

/* ========================================================
   REFRESH PROGRESS BAR
   ======================================================== */

.progress-container {
    margin-top: 22px;
    padding: 18px;
    background: #101e31;
    border: 1px solid #304963;
    border-radius: 10px;
}

.progress-text {
    margin-bottom: 12px;
    color: #dce9fa;
    font-size: 15px;
    font-weight: bold;
}

.progress-track {
    width: 100%;
    height: 16px;
    background: #253a55;
    border-radius: 10px;
    overflow: hidden;
}

.progress-fill {
    height: 100%;
    width: 0%;
    background: #3287ff;
    transition: width 0.3s;
}

.progress-detail {
    margin-top: 12px;
    color: #aab9cc;
    font-size: 13px;
}

/* ========================================================
   SORTING
   ======================================================== */

.sortable {
    cursor: pointer;
    user-select: none;
}

.sortable:hover {
    color: #59a3ff;
}

.sort-indicator {
    color: #59a3ff;
    margin-left: 5px;
}

/* ========================================================
   FILTER INFORMATION
   ======================================================== */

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

/* ========================================================
   RESPONSIVE
   ======================================================== */

@media (max-width: 1100px) {

    .cards {
        grid-template-columns: repeat(3, 1fr);
    }

    .form-grid {
        grid-template-columns: 1fr;
    }
}

@media (max-width: 700px) {

    .sidebar {
        width: 100%;
        height: auto;
        position: relative;
        padding: 15px;
    }

    .subtitle {
        margin-bottom: 15px;
    }

    .main {
        margin-left: 0;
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

<!-- =====================================================
     SIDEBAR
     ===================================================== -->

<aside class="sidebar">

    <div class="logo">🔐 VCC</div>

    <div class="subtitle">
        Certificate Expire
    </div>

    <button
        class="nav active"
        id="homeNav"
        onclick="showPage('home')">

        ⌂ &nbsp; Home

    </button>

    <button
        class="nav"
        id="manageNav"
        onclick="showPage('manage')">

        ▤ &nbsp; Manage Clusters

    </button>

</aside>


<main class="main">

<!-- =====================================================
     HOME PAGE
     ===================================================== -->

<section id="homePage">

    <div class="header">

        <div>

            <h1>VCC Certificate Expire</h1>

            <div class="description">
                Volvo Cars | OpenShift Certificate Monitoring
            </div>

        </div>

        <button
            class="primary"
            id="refreshButton"
            onclick="refreshData()">

            ⟳ Refresh Live Data

        </button>

    </div>


    <!-- REFRESH PROGRESS -->

    <div
        id="refreshProgress"
        class="progress-container hidden"
        role="status"
        aria-live="polite">

        <div
            class="progress-text"
            id="progressText">

            Preparing certificate checks...

        </div>

        <div class="progress-track">

            <div
                class="progress-fill"
                id="progressFill">
            </div>

        </div>

        <div
            class="progress-detail"
            id="currentEndpoint">
        </div>

    </div>


    <!-- SUMMARY CARDS -->

    <div class="cards">

        <button class="card"
            data-filter="all"
            onclick="selectCard('all', this)">

            <div class="card-label">
                Total Clusters
            </div>

            <div class="card-value"
                id="totalClusters">0</div>

        </button>


        <button class="card"
            data-filter="all"
            onclick="selectCard('all', this)">

            <div class="card-label">
                Total Endpoints
            </div>

            <div class="card-value"
                id="totalEndpoints">0</div>

        </button>


        <button class="card"
            data-filter="Healthy"
            onclick="selectCard('Healthy', this)">

            <div class="card-label">
                Healthy
            </div>

            <div class="card-value"
                id="healthy">0</div>

        </button>


        <button class="card"
            data-filter="expiring30"
            onclick="selectCard('expiring30', this)">

            <div class="card-label">
                Expiring ≤30 Days
            </div>

            <div class="card-value"
                id="expiring30">0</div>

        </button>


        <button class="card"
            data-filter="expiring15"
            onclick="selectCard('expiring15', this)">

            <div class="card-label">
                Expiring ≤15 Days
            </div>

            <div class="card-value"
                id="expiring15">0</div>

        </button>


        <button class="card"
            data-filter="Expired"
            onclick="selectCard('Expired', this)">

            <div class="card-label">
                Expired
            </div>

            <div class="card-value"
                id="expired">0</div>

        </button>

    </div>


    <!-- CERTIFICATE TABLE -->

    <div class="panel">

        <h2>Certificate Monitoring</h2>

        <div class="tabs">

            <button
                class="tab active"
                id="apiTab"
                onclick="changeTab('API')">

                API Certificates

            </button>

            <button
                class="tab"
                id="consoleTab"
                onclick="changeTab('Console')">

                Console Certificates

            </button>

        </div>


        <div class="toolbar">

            <input
                class="search"
                id="search"
                placeholder="⌕ Search clusters"
                oninput="renderTable()"
            >

            <select
                id="statusFilter"
                onchange="renderTable()">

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

            <button
                class="secondary"
                onclick="window.location.href='/api/certificates/export'">

                Download Excel

            </button>

        </div>


        <div
            id="filterInfo"
            class="filter-info hidden">

            <span id="filterText"></span>

            <button
                class="clear-filter"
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

                        <th
                            class="sortable"
                            id="daysSortHeader"
                            onclick="toggleDaysSort()"
                            title="Click to change sorting order">

                            Days Left

                            <span
                                class="sort-indicator"
                                id="sortIndicator">▲</span>

                        </th>

                        <th>Status</th>

                        <th>Last Checked UTC</th>

                    </tr>

                </thead>

                <tbody id="certificateTable"></tbody>

            </table>

        </div>

        <div
            class="muted"
            id="lastUpdated">

            Certificate data refreshes automatically.

        </div>

    </div>

</section>


<!-- =====================================================
     MANAGE CLUSTERS PAGE
     ===================================================== -->

<section id="managePage" class="hidden">

    <h1>Manage Clusters</h1>

    <div class="description">

        Add, update, import, or delete OpenShift endpoints.

    </div>


    <!-- ADD / UPDATE -->

    <div class="panel">

        <h2>Add / Update Cluster</h2>

        <div class="form-grid">

            <div>

                <label for="clusterName">
                    Cluster Name
                </label>

                <input
                    id="clusterName"
                    placeholder="Cluster name">

            </div>

            <div>

                <label for="certificateType">
                    Certificate Type
                </label>

                <select id="certificateType">

                    <option value="API">API</option>

                    <option value="Console">Console</option>

                </select>

            </div>

            <div>

                <label for="endpointURL">
                    Endpoint URL
                </label>

                <input
                    id="endpointURL"
                    placeholder="https://api.example.com:6443">

            </div>

        </div>

        <button
            class="primary"
            onclick="saveCluster()">

            Save Cluster

        </button>

        <div
            class="message"
            id="saveMessage">
        </div>

    </div>


    <!-- EXCEL IMPORT -->

    <div class="panel">

        <h2>Import Clusters from Excel</h2>

        <p class="muted">

            Sheet 1: Cluster Name, Console URL

            <br>

            Sheet 2: Cluster Name, API URL

        </p>

        <input
            type="file"
            id="excelFile"
            accept=".xlsx,.xls">

        <button
            class="primary"
            onclick="uploadExcel()">

            Upload Excel

        </button>

        <div
            class="message"
            id="uploadMessage">
        </div>

    </div>


    <!-- CONFIGURED CLUSTERS -->

    <div class="panel">

        <h2>Configured Clusters</h2>

        <div class="table-wrap">

            <table>

                <thead>

                    <tr>

                        <th>Cluster Name</th>

                        <th>Certificate Type</th>

                        <th>URL</th>

                        <th>Action</th>

                    </tr>

                </thead>

                <tbody id="clustersTable"></tbody>

            </table>

        </div>

    </div>

</section>

</main>


<!-- =====================================================
     JAVASCRIPT
     ===================================================== -->

<script>

let certificates = [];

let currentType = "API";

let selectedCardFilter = "all";

let sortAscending = true;

let showingAllTypes = false;

let refreshPolling = false;


/* ========================================================
   NAVIGATION
   ======================================================== */


function showPage(page) {

    document.getElementById("homePage")
        .classList.toggle(
            "hidden",
            page !== "home"
        );

    document.getElementById("managePage")
        .classList.toggle(
            "hidden",
            page !== "manage"
        );

    document.getElementById("homeNav")
        .classList.toggle(
            "active",
            page === "home"
        );

    document.getElementById("manageNav")
        .classList.toggle(
            "active",
            page === "manage"
        );

    if (page === "manage") {

        loadClusters();

    }

}


/* ========================================================
   CERTIFICATE TABS
   ======================================================== */


function changeTab(type) {

    currentType = type;

    showingAllTypes = false;

    selectedCardFilter = "all";

    document.querySelectorAll(".card")
        .forEach(card => {

            card.classList.remove("selected");

        });

    document.getElementById("apiTab")
        .classList.toggle(
            "active",
            type === "API"
        );

    document.getElementById("consoleTab")
        .classList.toggle(
            "active",
            type === "Console"
        );

    renderTable();

}


/* ========================================================
   CLICKABLE SUMMARY CARDS
   ======================================================== */


function selectCard(filter, element) {

    selectedCardFilter = filter;

    showingAllTypes = true;

    document.querySelectorAll(".card")
        .forEach(card => {

            card.classList.remove("selected");

        });

    element.classList.add("selected");

    document.getElementById("search").value = "";

    document.getElementById("statusFilter").value = "";

    renderTable();

    document.querySelector(".panel")
        .scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

}


function clearCardFilter() {

    selectedCardFilter = "all";

    showingAllTypes = false;

    document.querySelectorAll(".card")
        .forEach(card => {

            card.classList.remove("selected");

        });

    document.getElementById("search").value = "";

    document.getElementById("statusFilter").value = "";

    renderTable();

}


/* ========================================================
   SORT DAYS LEFT
   ======================================================== */


function toggleDaysSort() {

    sortAscending = !sortAscending;

    document.getElementById("sortIndicator")
        .textContent = sortAscending ? "▲" : "▼";

    renderTable();

}


/* ========================================================
   CREATE TABLE CELL
   ======================================================== */


function textCell(row, value) {

    const cell = document.createElement("td");

    cell.textContent = value ?? "-";

    row.appendChild(cell);

    return cell;

}


/* ========================================================
   LOAD CERTIFICATES
   ======================================================== */


async function loadCertificates() {

    try {

        const response = await fetch(
            "/api/certificates"
        );

        if (!response.ok) {

            throw new Error(
                "Unable to load certificates"
            );

        }

        certificates = await response.json();

        updateCards();

        renderTable();

        document.getElementById("lastUpdated")
            .textContent =
                "Data loaded: " +
                new Date().toLocaleString();

    } catch (error) {

        document.getElementById("lastUpdated")
            .textContent = error.message;

    }

}


/* ========================================================
   SUMMARY CARDS
   ======================================================== */


function updateCards() {

    const clusters = new Set(
        certificates.map(
            c => c.cluster_name
        )
    );

    document.getElementById("totalClusters")
        .textContent = clusters.size;

    document.getElementById("totalEndpoints")
        .textContent = certificates.length;

    document.getElementById("healthy")
        .textContent = certificates.filter(
            c => c.status === "Healthy"
        ).length;

    document.getElementById("expiring30")
        .textContent = certificates.filter(
            c =>
                c.days_left !== null &&
                c.days_left >= 0 &&
                c.days_left <= 30
        ).length;

    document.getElementById("expiring15")
        .textContent = certificates.filter(
            c =>
                c.days_left !== null &&
                c.days_left >= 0 &&
                c.days_left <= 15
        ).length;

    document.getElementById("expired")
        .textContent = certificates.filter(
            c => c.status === "Expired"
        ).length;

}


/* ========================================================
   CERTIFICATE TABLE
   ======================================================== */


function renderTable() {

    const tbody = document.getElementById(
        "certificateTable"
    );

    tbody.replaceChildren();

    const search = document.getElementById("search")
        .value.toLowerCase();

    const status = document.getElementById(
        "statusFilter"
    ).value;

    let filtered = certificates.filter(c => {

        const matchesType =
            showingAllTypes ||
            c.certificate_type === currentType;

        const matchesSearch =
            c.cluster_name.toLowerCase()
                .includes(search);

        const matchesStatus =
            !status ||
            c.status === status;

        let matchesCard = true;

        if (selectedCardFilter === "Healthy") {

            matchesCard =
                c.status === "Healthy";

        }

        if (selectedCardFilter === "Expired") {

            matchesCard =
                c.status === "Expired";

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


    /* SORT DAYS LEFT */

    filtered.sort((a, b) => {

        const aUnknown = a.days_left === null;
        const bUnknown = b.days_left === null;

        if (aUnknown && bUnknown) {
            return 0;
        }

        if (aUnknown) {
            return 1;
        }

        if (bUnknown) {
            return -1;
        }

        return sortAscending
            ? a.days_left - b.days_left
            : b.days_left - a.days_left;

    });


    /* FILTER INFORMATION */

    const filterInfo = document.getElementById(
        "filterInfo"
    );

    const filterText = document.getElementById(
        "filterText"
    );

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

        filterText.textContent =
            label +
            " | API + Console | " +
            filtered.length +
            " matching endpoints";

    } else {

        filterInfo.classList.add("hidden");

    }


    /* DISPLAY ROWS */

    filtered.forEach(c => {

        const row = document.createElement("tr");

        textCell(
            row,
            c.cluster_name
        );

        const urlCell = textCell(
            row,
            c.url
        );

        urlCell.className = "url";

        textCell(
            row,
            c.expire_year
        );

        textCell(
            row,
            c.expire_month
        );

        textCell(
            row,
            c.expire_date
        );

        textCell(
            row,
            c.days_left
        );

        const statusCell = document.createElement(
            "td"
        );

        const badge = document.createElement(
            "span"
        );

        badge.className =
            "badge " +
            c.status.replaceAll(" ", "");

        badge.textContent = c.status;

        statusCell.appendChild(badge);

        row.appendChild(statusCell);

        textCell(
            row,
            c.last_checked
        );

        if (c.error) {
            row.title = c.error;
        }

        tbody.appendChild(row);

    });


    /* EMPTY RESULT */

    if (filtered.length === 0) {

        const row = document.createElement("tr");

        const cell = document.createElement("td");

        cell.colSpan = 8;

        cell.textContent =
            "No matching certificates found.";

        row.appendChild(cell);

        tbody.appendChild(row);

    }

}


/* ========================================================
   LIVE REFRESH PROGRESS
   ======================================================== */


async function refreshData() {

    const button = document.getElementById(
        "refreshButton"
    );

    button.disabled = true;

    button.textContent =
        "Checking certificates...";

    document.getElementById("refreshProgress")
        .classList.remove("hidden");

    document.getElementById("progressFill")
        .style.width = "0%";

    document.getElementById("progressText")
        .textContent =
            "Preparing certificate checks...";

    try {

        const response = await fetch(
            "/api/certificates/refresh",
            {
                method: "POST"
            }
        );

        if (!response.ok && response.status !== 409) {

            throw new Error(
                "Unable to start certificate refresh"
            );

        }

        await monitorRefreshProgress();

    } catch (error) {

        document.getElementById("progressText")
            .textContent = error.message;

    } finally {

        button.disabled = false;

        button.textContent =
            "⟳ Refresh Live Data";

    }

}


/* ========================================================
   POLL REFRESH STATUS
   ======================================================== */


async function monitorRefreshProgress() {

    if (refreshPolling) {
        return;
    }

    refreshPolling = true;

    try {

        while (true) {

            const response = await fetch(
                "/api/certificates/refresh/status"
            );

            if (!response.ok) {

                throw new Error(
                    "Unable to read refresh progress"
                );

            }

            const state = await response.json();

            const percentage = state.percentage;

            document.getElementById("progressFill")
                .style.width =
                    percentage + "%";

            document.getElementById("progressText")
                .textContent =
                    "Checking certificates: " +
                    state.completed +
                    " / " +
                    state.total +
                    " (" +
                    percentage +
                    "%)";

            document.getElementById("currentEndpoint")
                .textContent =
                    state.current || "";

            /* UPDATE DASHBOARD DURING REFRESH */

            await loadCertificates();

            if (!state.running) {

                if (state.error) {

                    throw new Error(
                        state.error
                    );

                }

                document.getElementById("progressText")
                    .textContent =
                        "Completed: " +
                        state.completed +
                        " / " +
                        state.total +
                        " endpoints checked";

                document.getElementById("progressFill")
                    .style.width = "100%";

                document.getElementById("currentEndpoint")
                    .textContent =
                        "Certificate refresh completed successfully.";

                break;

            }

            await new Promise(
                resolve => setTimeout(resolve, 1000)
            );

        }

    } finally {

        refreshPolling = false;

    }

}


/* ========================================================
   SAVE CLUSTER
   ======================================================== */


async function saveCluster() {

    const data = {

        cluster_name:
            document.getElementById("clusterName").value,

        certificate_type:
            document.getElementById("certificateType").value,

        endpoint_url:
            document.getElementById("endpointURL").value

    };

    try {

        const response = await fetch(
            "/api/clusters",
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify(data)
            }
        );

        const result = await response.json();

        document.getElementById("saveMessage")
            .textContent =
                result.message || result.error;

        if (response.ok) {

            document.getElementById("clusterName")
                .value = "";

            document.getElementById("endpointURL")
                .value = "";

            await loadClusters();

            await loadCertificates();

        }

    } catch (error) {

        document.getElementById("saveMessage")
            .textContent = error.message;

    }

}


/* ========================================================
   LOAD CLUSTERS
   ======================================================== */


async function loadClusters() {

    const response = await fetch(
        "/api/clusters"
    );

    if (!response.ok) {
        return;
    }

    const clusters = await response.json();

    const tbody = document.getElementById(
        "clustersTable"
    );

    tbody.replaceChildren();

    clusters.forEach(c => {

        const row = document.createElement("tr");

        textCell(
            row,
            c.cluster_name
        );

        textCell(
            row,
            c.certificate_type
        );

        textCell(
            row,
            c.endpoint_url
        );

        const actionCell = document.createElement(
            "td"
        );

        const button = document.createElement(
            "button"
        );

        button.className = "danger";

        button.textContent = "Delete";

        button.addEventListener(
            "click",
            () => deleteCluster(c.id)
        );

        actionCell.appendChild(button);

        row.appendChild(actionCell);

        tbody.appendChild(row);

    });

}


/* ========================================================
   DELETE CLUSTER
   ======================================================== */


async function deleteCluster(id) {

    if (!confirm(
        "Are you sure you want to delete this endpoint?"
    )) {
        return;
    }

    const response = await fetch(
        "/api/clusters/" + id,
        {
            method: "DELETE"
        }
    );

    if (response.ok) {

        await loadClusters();

        await loadCertificates();

    } else {

        alert(
            "Unable to delete endpoint"
        );

    }

}


/* ========================================================
   EXCEL UPLOAD
   ======================================================== */


async function uploadExcel() {

    const input = document.getElementById(
        "excelFile"
    );

    if (!input.files.length) {

        alert(
            "Select an Excel file first"
        );

        return;

    }

    const form = new FormData();

    form.append(
        "file",
        input.files[0]
    );

    try {

        const response = await fetch(
            "/api/clusters/import",
            {
                method: "POST",
                body: form
            }
        );

        const result = await response.json();

        const message = document.getElementById(
            "uploadMessage"
        );

        if (!response.ok) {

            message.textContent =
                result.error;

            return;

        }

        message.textContent =
            "Saved " +
            result.saved +
            " endpoints." +
            (
                result.errors.length
                    ? "\\nErrors:\\n" +
                      result.errors.join("\\n")
                    : ""
            );

        await loadClusters();

        await loadCertificates();

    } catch (error) {

        document.getElementById("uploadMessage")
            .textContent = error.message;

    }

}


/* ========================================================
   INITIAL LOAD
   ======================================================== */


loadCertificates();


/* ========================================================
   AUTOMATIC DASHBOARD UPDATE
   ======================================================== */


setInterval(
    loadCertificates,
    300000
);


/* ========================================================
   RESUME EXISTING REFRESH PROGRESS
   ======================================================== */


async function resumeRefresh() {

    try {

        const response = await fetch(
            "/api/certificates/refresh/status"
        );

        if (!response.ok) {
            return;
        }

        const state = await response.json();

        if (state.running) {

            document.getElementById("refreshProgress")
                .classList.remove("hidden");

            const button = document.getElementById(
                "refreshButton"
            );

            button.disabled = true;

            button.textContent =
                "Checking certificates...";

            try {

                await monitorRefreshProgress();

            } finally {

                button.disabled = false;

                button.textContent =
                    "⟳ Refresh Live Data";

            }

        }

    } catch (error) {

        console.error(error);

    }

}


resumeRefresh();

</script>

</body>
</html>
"""


# ============================================================
# HOME PAGE
# ============================================================


@app.route("/")
@require_auth
def home():

    return render_template_string(
        HTML
    )


# ============================================================
# HEALTH CHECK
# ============================================================


@app.route("/api/health")
def health():

    return jsonify({
        "status": "running",
        "application": "VCC Certificate Expire"
    })


# ============================================================
# APPLICATION START
# ============================================================


if __name__ == "__main__":

    monitor = threading.Thread(
        target=background_monitor,
        daemon=True
    )

    monitor.start()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        threaded=True
    )
