import os
import io
import socket
import sqlite3
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import pandas as pd
import streamlit as st
from cryptography import x509
from cryptography.hazmat.primitives import hashes


# =========================================================
# VCC CERTIFICATE EXPIRE
# Volvo Cars OpenShift Certificate Monitoring
# =========================================================

st.set_page_config(
    page_title="VCC Certificate Expire",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

DATABASE = os.environ.get(
    "VCC_DB_PATH",
    "vcc_certificates.db"
)

CHECK_INTERVAL_HOURS = 6


# =========================================================
# DATABASE CONNECTION
# =========================================================

def get_connection():
    conn = sqlite3.connect(
        DATABASE,
        timeout=30
    )

    conn.execute("PRAGMA foreign_keys=ON")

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
                issuer TEXT,
                fingerprint TEXT,
                tls_valid TEXT,
                error TEXT,
                checked_at TEXT,
                FOREIGN KEY(cluster_id)
                    REFERENCES clusters(id)
            )
        """)


initialize_database()


# =========================================================
# DASHBOARD STYLING
# =========================================================

st.markdown("""
<style>

.block-container {
    padding-top: 1.5rem;
}

div[data-testid="stMetric"] {
    background: #1e293b;
    border: 1px solid #334155;
    padding: 18px;
    border-radius: 12px;
}

div[data-testid="stMetricLabel"] {
    color: #cbd5e1 !important;
    font-weight: 600;
}

div[data-testid="stMetricValue"] {
    color: #ffffff !important;
    font-size: 30px;
    font-weight: 700;
}

section[data-testid="stSidebar"] {
    background: #132b45;
}

section[data-testid="stSidebar"] * {
    color: #f1f5f9;
}

.stButton button {
    border-radius: 8px;
}

</style>
""", unsafe_allow_html=True)


# =========================================================
# CLUSTER MANAGEMENT
# =========================================================

def validate_url(url):

    url = str(url).strip()

    parsed = urlparse(url)

    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid hostname.")

    if parsed.username or parsed.password:
        raise ValueError(
            "URLs containing credentials are not allowed."
        )

    try:
        port = parsed.port

    except ValueError:
        raise ValueError("Invalid port.")

    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Invalid port.")

    return url


def save_cluster(name, cert_type, url):

    name = str(name).strip()

    if not name:
        raise ValueError("Cluster name is required.")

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
            """, (url, existing[0]))

            if existing[1] != url:

                conn.execute("""
                    DELETE FROM certificate_results
                    WHERE cluster_id = ?
                """, (existing[0],))

        else:

            conn.execute("""
                INSERT INTO clusters (
                    cluster_name,
                    certificate_type,
                    endpoint_url
                )
                VALUES (?, ?, ?)
            """, (name, cert_type, url))


def delete_cluster(cluster_id):

    with get_connection() as conn:

        conn.execute("""
            DELETE FROM certificate_results
            WHERE cluster_id = ?
        """, (cluster_id,))

        conn.execute("""
            DELETE FROM clusters
            WHERE id = ?
        """, (cluster_id,))


def load_clusters():

    with get_connection() as conn:

        return pd.read_sql_query("""
            SELECT
                id,
                cluster_name,
                certificate_type,
                endpoint_url
            FROM clusters
            ORDER BY cluster_name, certificate_type
        """, conn)


def load_results():

    with get_connection() as conn:

        return pd.read_sql_query("""
            SELECT
                c.id,
                c.cluster_name,
                c.certificate_type,
                c.endpoint_url,
                r.expiry_date,
                r.issuer,
                r.fingerprint,
                r.tls_valid,
                r.error,
                r.checked_at
            FROM clusters c
            LEFT JOIN certificate_results r
                ON c.id = r.cluster_id
            ORDER BY c.cluster_name, c.certificate_type
        """, conn)


# =========================================================
# SSL/TLS CERTIFICATE COLLECTION
# =========================================================

def get_certificate_details(url):

    parsed = urlparse(validate_url(url))

    hostname = parsed.hostname
    port = parsed.port or 443

    # Retrieve certificate metadata, including expired
    # or internally signed certificates.

    inspection_context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_CLIENT
    )

    inspection_context.check_hostname = False
    inspection_context.verify_mode = ssl.CERT_NONE

    with socket.create_connection(
        (hostname, port),
        timeout=8
    ) as raw_socket:

        with inspection_context.wrap_socket(
            raw_socket,
            server_hostname=hostname
        ) as tls_socket:

            tls_socket.settimeout(8)

            der_certificate = tls_socket.getpeercert(
                binary_form=True
            )

    if not der_certificate:
        raise ValueError(
            "Server did not present a certificate."
        )

    certificate = x509.load_der_x509_certificate(
        der_certificate
    )

    expiry = certificate.not_valid_after_utc

    issuer = certificate.issuer.rfc4514_string()

    fingerprint = certificate.fingerprint(
        hashes.SHA256()
    ).hex()

    # Perform independent TLS verification.

    validation_context = ssl.create_default_context()

    try:

        with socket.create_connection(
            (hostname, port),
            timeout=8
        ) as raw_socket:

            with validation_context.wrap_socket(
                raw_socket,
                server_hostname=hostname
            ) as tls_socket:

                tls_socket.settimeout(8)

        tls_valid = "Valid"

    except ssl.SSLCertVerificationError as exc:

        tls_valid = (
            f"Invalid: {exc.verify_message}"
        )

    except Exception as exc:

        tls_valid = (
            f"Validation failed: "
            f"{type(exc).__name__}: {exc}"
        )

    return {
        "expiry_date": expiry.isoformat(),
        "issuer": issuer,
        "fingerprint": fingerprint,
        "tls_valid": tls_valid,
        "error": None
    }


# =========================================================
# CHECK CERTIFICATE
# =========================================================

def check_certificate(cluster):

    cluster_id = int(cluster["id"])
    url = cluster["endpoint_url"]

    checked_at = datetime.now(
        timezone.utc
    ).isoformat()

    try:

        result = get_certificate_details(url)

    except socket.timeout:

        result = {
            "expiry_date": None,
            "issuer": None,
            "fingerprint": None,
            "tls_valid": "Unknown",
            "error": "Connection Timeout"
        }

    except socket.gaierror as exc:

        result = {
            "expiry_date": None,
            "issuer": None,
            "fingerprint": None,
            "tls_valid": "Unknown",
            "error": f"DNS Failure: {exc}"
        }

    except Exception as exc:

        result = {
            "expiry_date": None,
            "issuer": None,
            "fingerprint": None,
            "tls_valid": "Unknown",
            "error": (
                f"{type(exc).__name__}: {exc}"
            )
        }

    with get_connection() as conn:

        conn.execute("""
            INSERT OR REPLACE INTO certificate_results (
                cluster_id,
                expiry_date,
                issuer,
                fingerprint,
                tls_valid,
                error,
                checked_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            cluster_id,
            result["expiry_date"],
            result["issuer"],
            result["fingerprint"],
            result["tls_valid"],
            result["error"],
            checked_at
        ))

    return result


# =========================================================
# REFRESH CERTIFICATES
# =========================================================

def refresh_certificates(force=False):

    clusters = load_clusters()

    if clusters.empty:
        return 0

    existing = load_results().set_index("id")

    current_time = datetime.now(timezone.utc)

    due_clusters = []

    for _, cluster in clusters.iterrows():

        last_check = existing.loc[
            cluster["id"],
            "checked_at"
        ]

        if force or pd.isna(last_check):

            due_clusters.append(cluster)

        else:

            try:

                last_time = datetime.fromisoformat(
                    str(last_check)
                )

                elapsed = (
                    current_time - last_time
                ).total_seconds()

                if elapsed >= CHECK_INTERVAL_HOURS * 3600:
                    due_clusters.append(cluster)

            except (ValueError, TypeError):

                due_clusters.append(cluster)

    if not due_clusters:
        return 0

    progress = None

    if force:

        progress = st.progress(
            0,
            text="Checking certificates..."
        )

    total = len(due_clusters)

    for index, cluster in enumerate(
        due_clusters,
        start=1
    ):

        if progress is not None:

            progress.progress(
                index / total,
                text=(
                    f"Checking {index}/{total}: "
                    f"{cluster['cluster_name']} "
                    f"({cluster['certificate_type']})"
                )
            )

        check_certificate(cluster)

    if progress is not None:
        progress.empty()

    return total


# =========================================================
# CERTIFICATE EXPIRY STATUS
# =========================================================

def get_status(days):

    if pd.isna(days):
        return "Unknown"

    days = int(days)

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


# =========================================================
# CONNECTION STATUS
# =========================================================

def get_connection_status(row):

    if pd.isna(row["checked_at"]):
        return "Not Checked"

    if pd.notna(row["error"]):

        error = str(row["error"]).lower()

        if (
            "timed out" in error
            or "timeout" in error
        ):
            return "Connection Timeout"

        if (
            "dns failure" in error
            or "gaierror" in error
            or "getaddrinfo" in error
        ):
            return "DNS Failure"

        return "Failed"

    return "Connected"


# =========================================================
# PREPARE DASHBOARD DATA
# =========================================================

def prepare_dashboard_data():

    df = load_results()

    if df.empty:
        return df

    expiry = pd.to_datetime(
        df["expiry_date"],
        utc=True,
        errors="coerce"
    )

    today = pd.Timestamp.now(
        tz="UTC"
    ).normalize()

    df["Days Left"] = (
        expiry.dt.normalize() - today
    ).dt.days.astype("Int64")

    df["Expire Year"] = (
        expiry.dt.year.astype("Int64")
    )

    df["Expire Month"] = (
        expiry.dt.month_name()
    )

    df["Expire Date"] = (
        expiry.dt.day.astype("Int64")
    )

    df["Status"] = (
        df["Days Left"].apply(get_status)
    )

    df["Connection Status"] = df.apply(
        get_connection_status,
        axis=1
    )

    return df


# =========================================================
# DISPLAY CERTIFICATE TABLE
# =========================================================

def display_certificate_table(
    df,
    cert_type,
    key_prefix=""
):

    filtered = df[
        df["certificate_type"] == cert_type
    ].copy()

    if filtered.empty:

        st.info(
            f"No {cert_type} certificates configured."
        )

        return

    search = st.text_input(
        f"Search {cert_type} clusters",
        key=f"search_{key_prefix}_{cert_type}"
    )

    if search:

        filtered = filtered[
            filtered["cluster_name"].str.contains(
                search,
                case=False,
                na=False,
                regex=False
            )
        ]

    status_filter = st.multiselect(
        "Filter by expiry status",
        [
            "Healthy",
            "Attention",
            "Warning",
            "Critical",
            "Urgent",
            "Expires Today",
            "Expired",
            "Unknown"
        ],
        key=f"filter_{key_prefix}_{cert_type}"
    )

    if status_filter:

        filtered = filtered[
            filtered["Status"].isin(status_filter)
        ]

    url_column = (
        "API URL"
        if cert_type == "API"
        else "Console URL"
    )

    display = filtered[[
        "cluster_name",
        "endpoint_url",
        "Expire Year",
        "Expire Month",
        "Expire Date",
        "Days Left",
        "Status",
        "Connection Status",
        "tls_valid",
        "error",
        "checked_at"
    ]].copy()

    display.columns = [
        "Cluster Name",
        url_column,
        "Expire Year",
        "Expire Month",
        "Expire Date",
        "Days Left",
        "Status",
        "Connection Status",
        "TLS Validation",
        "Error",
        "Last Checked UTC"
    ]

    st.dataframe(
        display,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Days Left":
                st.column_config.NumberColumn(
                    "Days Left",
                    format="%d"
                )
        }
    )

    st.caption(
        "Days Left is calculated using UTC. "
        "Negative values indicate expired certificates. "
        "Unknown means expiry information could not "
        "be retrieved."
    )


# =========================================================
# EXCEL REPORT GENERATION
# =========================================================

def create_excel_report(df):

    output = io.BytesIO()

    with pd.ExcelWriter(
        output,
        engine="openpyxl"
    ) as writer:

        for cert_type, sheet_name in [
            ("API", "API Certificates"),
            ("Console", "Console Certificates")
        ]:

            subset = df[
                df["certificate_type"] == cert_type
            ].copy()

            url_name = (
                "API URL"
                if cert_type == "API"
                else "Console URL"
            )

            columns = [
                "cluster_name",
                "endpoint_url",
                "Expire Year",
                "Expire Month",
                "Expire Date",
                "Days Left",
                "Status",
                "Connection Status",
                "tls_valid",
                "error",
                "checked_at"
            ]

            report = subset[columns].copy()

            report.columns = [
                "Cluster Name",
                url_name,
                "Expire Year",
                "Expire Month",
                "Expire Date",
                "Days Left",
                "Status",
                "Connection Status",
                "TLS Validation",
                "Error",
                "Last Checked UTC"
            ]

            report.to_excel(
                writer,
                sheet_name=sheet_name,
                index=False
            )

            worksheet = writer.sheets[sheet_name]

            worksheet.freeze_panes = "A2"
            worksheet.auto_filter.ref = (
                worksheet.dimensions
            )

            for column_cells in worksheet.columns:

                letter = (
                    column_cells[0].column_letter
                )

                max_length = max(
                    len(str(cell.value or ""))
                    for cell in column_cells
                )

                worksheet.column_dimensions[
                    letter
                ].width = min(
                    max(max_length + 2, 14),
                    60
                )

    output.seek(0)

    return output.getvalue()


# =========================================================
# NORMALIZE EXCEL COLUMN NAMES
# =========================================================

def normalize_excel_columns(df):

    df = df.copy()

    df.columns = [
        str(column)
        .strip()
        .lower()
        .replace(" ", "")
        for column in df.columns
    ]

    return df


# =========================================================
# SIDEBAR NAVIGATION
# =========================================================

st.sidebar.title("🔐 VCC")
st.sidebar.subheader("Certificate Expire")

st.sidebar.divider()

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "API Certificates",
        "Console Certificates",
        "Manage Clusters",
        "Download Reports",
        "Settings"
    ]
)

st.sidebar.divider()

st.sidebar.caption(
    "Volvo Cars | OpenShift Monitoring"
)


# =========================================================
# MAIN DASHBOARD
# =========================================================

if page == "Dashboard":

    st.title("🔐 VCC Certificate Expire")

    st.caption(
        "Volvo Cars | OpenShift SSL/TLS "
        "Certificate Monitoring"
    )

    if st.button(
        "🔄 Refresh Live Data",
        type="primary"
    ):

        checked = refresh_certificates(
            force=True
        )

        st.success(
            f"Checked {checked} endpoints."
        )

    @st.fragment(run_every="5m")
    def live_dashboard():

        refresh_certificates(force=False)

        df = prepare_dashboard_data()

        if df.empty:

            st.warning(
                "No clusters configured. "
                "Go to Manage Clusters."
            )

            return

        total_clusters = (
            df["cluster_name"].nunique()
        )

        total_endpoints = len(df)

        healthy = (
            df["Status"] == "Healthy"
        ).sum()

        expiring_30 = (
            df["Days Left"].between(0, 30)
        ).sum()

        expiring_15 = (
            df["Days Left"].between(0, 15)
        ).sum()

        expired = (
            df["Status"] == "Expired"
        ).sum()

        failed = df[
            "Connection Status"
        ].isin([
            "Connection Timeout",
            "DNS Failure",
            "Failed"
        ]).sum()

        cards = st.columns(7)

        cards[0].metric(
            "Total Clusters",
            int(total_clusters)
        )

        cards[1].metric(
            "Total Endpoints",
            int(total_endpoints)
        )

        cards[2].metric(
            "Healthy",
            int(healthy)
        )

        cards[3].metric(
            "Expiring ≤30 Days",
            int(expiring_30)
        )

        cards[4].metric(
            "Expiring ≤15 Days",
            int(expiring_15)
        )

        cards[5].metric(
            "Expired",
            int(expired)
        )

        cards[6].metric(
            "Connection Failures",
            int(failed)
        )

        st.caption(
            "Certificates expiring within 15 days "
            "are also included in the 30-day count."
        )

        st.divider()

        st.subheader(
            "Certificate Monitoring"
        )

        tab1, tab2 = st.tabs([
            "🔐 API Certificates",
            "🌐 Console Certificates"
        ])

        with tab1:

            display_certificate_table(
                df,
                "API",
                "dashboard"
            )

        with tab2:

            display_certificate_table(
                df,
                "Console",
                "dashboard"
            )

        st.divider()

        st.subheader(
            "⚠️ Certificate Expiry Alerts"
        )

        alerts = df[
            df["Status"].isin([
                "Attention",
                "Warning",
                "Critical",
                "Urgent",
                "Expires Today",
                "Expired"
            ])
        ].copy()

        if alerts.empty:

            st.success(
                "No retrieved certificates "
                "are within the 90-day alert window."
            )

        else:

            alerts = alerts.sort_values(
                "Days Left",
                na_position="last"
            )

            st.dataframe(
                alerts[[
                    "cluster_name",
                    "certificate_type",
                    "Days Left",
                    "Status"
                ]].rename(columns={
                    "cluster_name":
                        "Cluster Name",
                    "certificate_type":
                        "Certificate Type"
                }),
                use_container_width=True,
                hide_index=True
            )

        latest = pd.to_datetime(
            df["checked_at"],
            utc=True,
            errors="coerce"
        ).max()

        if pd.notna(latest):

            st.caption(
                "Latest certificate check: "
                + latest.strftime(
                    "%Y-%m-%d %H:%M UTC"
                )
            )

        st.caption(
            "Dashboard refreshes every 5 minutes "
            "while open. Certificate endpoints are "
            "rechecked after 6 hours."
        )

    live_dashboard()


# =========================================================
# API CERTIFICATE PAGE
# =========================================================

elif page == "API Certificates":

    st.title(
        "🔐 API Certificate Monitoring"
    )

    df = prepare_dashboard_data()

    if df.empty:

        st.info(
            "No certificate data available."
        )

    else:

        display_certificate_table(
            df,
            "API",
            "api_page"
        )


# =========================================================
# CONSOLE CERTIFICATE PAGE
# =========================================================

elif page == "Console Certificates":

    st.title(
        "🌐 Console Certificate Monitoring"
    )

    df = prepare_dashboard_data()

    if df.empty:

        st.info(
            "No certificate data available."
        )

    else:

        display_certificate_table(
            df,
            "Console",
            "console_page"
        )


# =========================================================
# MANAGE CLUSTERS
# =========================================================

elif page == "Manage Clusters":

    st.title("🖥️ Manage Clusters")

    tab1, tab2, tab3 = st.tabs([
        "Upload Excel",
        "Add / Update Cluster",
        "View / Delete Clusters"
    ])

    # -----------------------------------------------------
    # EXCEL UPLOAD
    # -----------------------------------------------------

    with tab1:

        st.subheader(
            "Upload Cluster Excel"
        )

        st.info(
            "Upload Excel once. Cluster URLs "
            "are saved in the SQLite database."
        )

        uploaded_file = st.file_uploader(
            "Choose Excel file",
            type=["xlsx", "xls"]
        )

        if uploaded_file is not None:

            try:

                excel = pd.ExcelFile(
                    uploaded_file
                )

                if len(excel.sheet_names) < 2:

                    st.error(
                        "Excel must contain "
                        "at least two sheets."
                    )

                else:

                    console_df = pd.read_excel(
                        excel,
                        sheet_name=0
                    )

                    api_df = pd.read_excel(
                        excel,
                        sheet_name=1
                    )

                    console_df = (
                        normalize_excel_columns(
                            console_df
                        )
                    )

                    api_df = (
                        normalize_excel_columns(
                            api_df
                        )
                    )

                    required_console = {
                        "clustername",
                        "consoleurl"
                    }

                    required_api = {
                        "clustername",
                        "apiurl"
                    }

                    valid_console = (
                        required_console.issubset(
                            console_df.columns
                        )
                    )

                    valid_api = (
                        required_api.issubset(
                            api_df.columns
                        )
                    )

                    if not valid_console or not valid_api:

                        st.error(
                            "Invalid Excel format. "
                            "Sheet 1 requires Cluster Name "
                            "and Console URL. "
                            "Sheet 2 requires Cluster Name "
                            "and API URL."
                        )

                    else:

                        st.success(
                            "Excel format validated."
                        )

                        st.write("Console URLs")

                        st.dataframe(
                            console_df,
                            use_container_width=True
                        )

                        st.write("API URLs")

                        st.dataframe(
                            api_df,
                            use_container_width=True
                        )

                        if st.button(
                            "Save Cluster Details"
                        ):

                            saved = 0
                            errors = []

                            sources = [
                                (
                                    "Console",
                                    console_df,
                                    "consoleurl"
                                ),
                                (
                                    "API",
                                    api_df,
                                    "apiurl"
                                )
                            ]

                            for (
                                cert_type,
                                frame,
                                url_column
                            ) in sources:

                                for row_number, row in (
                                    frame.iterrows()
                                ):

                                    name = row[
                                        "clustername"
                                    ]

                                    url = row[
                                        url_column
                                    ]

                                    if (
                                        pd.isna(name)
                                        or pd.isna(url)
                                    ):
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
                                            f"{cert_type} "
                                            f"row {row_number + 2}: "
                                            f"{exc}"
                                        )

                            st.success(
                                f"Saved or updated "
                                f"{saved} endpoints."
                            )

                            for error in errors:
                                st.error(error)

            except Exception as exc:

                st.error(
                    f"Excel processing failed: {exc}"
                )

    # -----------------------------------------------------
    # ADD / UPDATE CLUSTER
    # -----------------------------------------------------

    with tab2:

        st.subheader(
            "Add or Update Cluster"
        )

        with st.form("cluster_form"):

            name = st.text_input(
                "Cluster Name"
            )

            cert_type = st.selectbox(
                "Certificate Type",
                ["API", "Console"]
            )

            url = st.text_input(
                "Endpoint URL",
                placeholder=(
                    "https://api.example.com:6443"
                )
            )

            submitted = (
                st.form_submit_button(
                    "Save Cluster"
                )
            )

            if submitted:

                try:

                    save_cluster(
                        name,
                        cert_type,
                        url
                    )

                    st.success(
                        "Cluster saved successfully."
                    )

                except Exception as exc:

                    st.error(str(exc))

    # -----------------------------------------------------
    # VIEW / DELETE CLUSTERS
    # -----------------------------------------------------

    with tab3:

        st.subheader(
            "Configured Clusters"
        )

        clusters = load_clusters()

        if clusters.empty:

            st.info(
                "No clusters configured."
            )

        else:

            st.dataframe(
                clusters,
                use_container_width=True,
                hide_index=True
            )

            options = {
                (
                    f"{row['cluster_name']} | "
                    f"{row['certificate_type']} | "
                    f"{row['endpoint_url']} "
                    f"(ID {row['id']})"
                ): int(row["id"])
                for _, row in clusters.iterrows()
            }

            selected = st.selectbox(
                "Select endpoint to delete",
                list(options.keys())
            )

            confirm = st.checkbox(
                "I confirm that I want "
                "to delete this endpoint."
            )

            if st.button(
                "Delete Selected Endpoint"
            ):

                if not confirm:

                    st.warning(
                        "Please confirm deletion."
                    )

                else:

                    delete_cluster(
                        options[selected]
                    )

                    st.success(
                        "Endpoint deleted."
                    )

                    st.rerun()


# =========================================================
# DOWNLOAD REPORTS
# =========================================================

elif page == "Download Reports":

    st.title(
        "📥 Download Certificate Reports"
    )

    df = prepare_dashboard_data()

    if df.empty:

        st.warning(
            "No certificate data available."
        )

    else:

        report = create_excel_report(df)

        st.download_button(
            label=(
                "Download Excel Certificate Report"
            ),
            data=report,
            file_name=(
                "VCC_Certificate_Report_"
                + datetime.now(
                    timezone.utc
                ).strftime("%Y%m%d")
                + ".xlsx"
            ),
            mime=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            )
        )

        st.success(
            "Report is ready for download."
        )


# =========================================================
# SETTINGS
# =========================================================

elif page == "Settings":

    st.title("⚙️ Settings")

    st.subheader(
        "Monitoring Configuration"
    )

    st.write(
        f"Certificate check interval: "
        f"{CHECK_INTERVAL_HOURS} hours"
    )

    st.write(
        "Dashboard refresh interval: 5 minutes"
    )

    thresholds = pd.DataFrame({
        "Days Left": [
            "More than 90",
            "61–90",
            "31–60",
            "16–30",
            "1–15",
            "0",
            "Less than 0"
        ],
        "Status": [
            "Healthy",
            "Attention",
            "Warning",
            "Critical",
            "Urgent",
            "Expires Today",
            "Expired"
        ]
    })

    st.dataframe(
        thresholds,
        use_container_width=True,
        hide_index=True
    )

    st.info(
        "This application checks certificates "
        "while the dashboard is open. "
        "For unattended monitoring in OpenShift, "
        "use a scheduled CronJob."
    )

    st.warning(
        "Before exposing this application through "
        "an OpenShift Route, configure approved "
        "authentication and restrict access "
        "to authorized users."
    )
