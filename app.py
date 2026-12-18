import streamlit as st
import pandas as pd
import sqlite3
import socket
import ssl
import io
from urllib.parse import urlparse
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes

# =========================================================
# VCC CERTIFICATE EXPIRE
# OpenShift API and Console Certificate Monitoring
# =========================================================

st.set_page_config(
    page_title="VCC Certificate Expire",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

DATABASE = "vcc_certificates.db"
CHECK_INTERVAL_HOURS = 6

# =========================================================
# DATABASE
# =========================================================

def get_connection():
    return sqlite3.connect(DATABASE, timeout=30)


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
                FOREIGN KEY(cluster_id) REFERENCES clusters(id)
            )
        """)


initialize_database()


# =========================================================
# STYLING
# =========================================================


st.markdown("""
<style>
    /* Main page spacing */
    .block-container {
        padding-top: 1.5rem;
    }

    /* Headings */
    h1, h2, h3 {
        color: #183153;
    }

    /* Metric cards */
    div[data-testid="stMetric"] {
        background: #1e293b;
        border: 1px solid #334155;
        padding: 20px;
        border-radius: 12px;
    }

    div[data-testid="stMetricLabel"] {
        color: #cbd5e1;
        font-weight: 600;
    }

    div[data-testid="stMetricValue"] {
        color: #ffffff;
        font-size: 32px;
        font-weight: 700;
    }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background: #132b45;
    }

    section[data-testid="stSidebar"] * {
        color: white;
    }

    /* Buttons */
    .stButton button {
        border-radius: 8px;
    }
</style>
""", unsafe_allow_html=True)

# =========================================================
# DATABASE FUNCTIONS
# =========================================================

def save_cluster(name, cert_type, url):
    name = str(name).strip()
    url = str(url).strip()

    if not name or not url:
        raise ValueError("Cluster name and URL are required.")

    parsed = urlparse(url)

    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("A valid HTTPS URL is required.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed.")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid URL port.")

    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Invalid port.")

    with get_connection() as conn:
        existing = conn.execute("""
            SELECT id, endpoint_url
            FROM clusters
            WHERE cluster_name = ? AND certificate_type = ?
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
                INSERT INTO clusters
                (cluster_name, certificate_type, endpoint_url)
                VALUES (?, ?, ?)
            """, (name, cert_type, url))


def delete_cluster(cluster_id):
    with get_connection() as conn:
        conn.execute(
            "DELETE FROM certificate_results WHERE cluster_id = ?",
            (cluster_id,)
        )
        conn.execute(
            "DELETE FROM clusters WHERE id = ?",
            (cluster_id,)
        )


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
# CERTIFICATE COLLECTION
# =========================================================

def get_certificate_details(url):
    """
    Retrieve the certificate presented by an HTTPS endpoint.

    The unverified TLS connection is used only to inspect
    certificate metadata, including expired certificates.

    A separate verified connection checks TLS trust and
    hostname validity.
    """

    parsed = urlparse(url)

    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS URLs are supported.")

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Missing hostname.")

    port = parsed.port or 443

    # Retrieve the presented certificate even if expired.
    inspection_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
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

            der_certificate = tls_socket.getpeercert(
                binary_form=True
            )

    if not der_certificate:
        raise ValueError("No certificate was presented.")

    certificate = x509.load_der_x509_certificate(
        der_certificate
    )

    expiry = certificate.not_valid_after_utc

    issuer = certificate.issuer.rfc4514_string()

    fingerprint = certificate.fingerprint(
        hashes.SHA256()
    ).hex()

    # Perform an independent certificate validation check.
    validation_context = ssl.create_default_context()

    try:
        with socket.create_connection(
            (hostname, port),
            timeout=8
        ) as raw_socket:

            with validation_context.wrap_socket(
                raw_socket,
                server_hostname=hostname
            ):
                pass

        tls_valid = "Valid"

    except ssl.SSLCertVerificationError as exc:
        tls_valid = f"Invalid: {exc.verify_message}"

    except Exception as exc:
        tls_valid = f"Validation failed: {exc}"

    return {
        "expiry_date": expiry.isoformat(),
        "issuer": issuer,
        "fingerprint": fingerprint,
        "tls_valid": tls_valid,
        "error": None
    }


def check_certificate(cluster):
    cluster_id = int(cluster["id"])
    url = cluster["endpoint_url"]

    checked_at = datetime.now(
        timezone.utc
    ).isoformat()

    try:
        result = get_certificate_details(url)

    except Exception as exc:
        result = {
            "expiry_date": None,
            "issuer": None,
            "fingerprint": None,
            "tls_valid": "Unknown",
            "error": str(exc)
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


def refresh_certificates(force=False):
    clusters = load_clusters()
    existing = load_results()

    if clusters.empty:
        return 0

    current_time = datetime.now(timezone.utc)
    checked = 0

    progress = None
    status_box = None

    if force:
        progress = st.progress(0)
        status_box = st.empty()

    for index, cluster in clusters.iterrows():

        should_check = force

        if not force:
            previous = existing[
                existing["id"] == cluster["id"]
            ]

            if previous.empty:
                should_check = True

            else:
                last_check = previous.iloc[0]["checked_at"]

                if pd.isna(last_check):
                    should_check = True

                else:
                    last_time = datetime.fromisoformat(
                        last_check
                    )

                    elapsed = (
                        current_time - last_time
                    ).total_seconds()

                    if elapsed >= CHECK_INTERVAL_HOURS * 3600:
                        should_check = True

        if should_check:
            if status_box is not None:
                status_box.info(
                    f"Checking {cluster['cluster_name']} "
                    f"({cluster['certificate_type']})..."
                )

            check_certificate(cluster)
            checked += 1

        if progress is not None:
            progress.progress(
                (index + 1) / len(clusters)
            )

    if status_box is not None:
        status_box.success(
            f"Certificate refresh completed. "
            f"Checked {checked} endpoints."
        )

    return checked


# =========================================================
# CERTIFICATE STATUS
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


def prepare_dashboard_data():
    df = load_results()

    if df.empty:
        return df

    expiry = pd.to_datetime(
        df["expiry_date"],
        utc=True,
        errors="coerce"
    )

    today = pd.Timestamp.now(tz="UTC").normalize()

    df["Days Left"] = (
        expiry.dt.normalize() - today
    ).dt.days.astype("Int64")

    df["Expire Year"] = expiry.dt.year.astype("Int64")
    df["Expire Month"] = expiry.dt.month_name()
    df["Expire Date"] = expiry.dt.day.astype("Int64")

    df["Status"] = df["Days Left"].apply(get_status)

    df["Connection Status"] = df["error"].apply(
        lambda x: "Failed" if pd.notna(x) else "Connected"
    )

    return df


# =========================================================
# DISPLAY TABLE
# =========================================================

def display_certificate_table(df, cert_type):
    filtered = df[
        df["certificate_type"] == cert_type
    ].copy()

    if filtered.empty:
        st.info(f"No {cert_type} certificates available.")
        return

    search = st.text_input(
        f"Search {cert_type} clusters",
        key=f"search_{cert_type}"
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
        key=f"filter_{cert_type}"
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
        "Connection Status"
    ]].copy()

    display.columns = [
        "Cluster Name",
        url_column,
        "Expire Year",
        "Expire Month",
        "Expire Date",
        "Days Left",
        "Status",
        "Connection Status"
    ]

    st.dataframe(
        display,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Days Left": st.column_config.NumberColumn(
                "Days Left",
                format="%d"
            )
        }
    )

    st.caption(
        "Days Left is calculated using the UTC calendar date. "
        "Negative values indicate expired certificates."
    )


# =========================================================
# EXCEL EXPORT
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
            worksheet.auto_filter.ref = worksheet.dimensions

            for column_cells in worksheet.columns:
                letter = column_cells[0].column_letter

                max_length = max(
                    len(str(cell.value or ""))
                    for cell in column_cells
                )

                worksheet.column_dimensions[letter].width = min(
                    max(max_length + 2, 14),
                    60
                )

    output.seek(0)
    return output.getvalue()


# =========================================================
# SIDEBAR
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
st.sidebar.caption("Volvo Cars | OpenShift Monitoring")


# =========================================================
# DASHBOARD
# =========================================================

if page == "Dashboard":

    st.title("🔐 VCC Certificate Expire")
    st.caption(
        "Volvo Cars | OpenShift SSL/TLS Certificate Monitoring"
    )

    col1, col2 = st.columns([3, 1])

    with col2:
        if st.button(
            "🔄 Refresh Live Data",
            use_container_width=True
        ):
            refresh_certificates(force=True)
            st.rerun()

    # Refresh the dashboard every five minutes while open.
    @st.fragment(run_every="5m")
    def live_dashboard():

        refresh_certificates(force=False)

        df = prepare_dashboard_data()

        if df.empty:
            st.warning(
                "No clusters configured. "
                "Go to Manage Clusters to upload Excel."
            )
            return

        total_clusters = df["cluster_name"].nunique()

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

        c1, c2, c3, c4, c5 = st.columns(5)

        c1.metric("Total Clusters", total_clusters)
        c2.metric("Healthy Certificates", healthy)
        c3.metric("Expiring ≤30 Days", expiring_30)
        c4.metric("Expiring ≤15 Days", expiring_15)
        c5.metric("Expired", expired)

        st.divider()

        st.subheader("Certificate Monitoring")

        tab1, tab2 = st.tabs([
            "🔐 API Certificates",
            "🌐 Console Certificates"
        ])

        with tab1:
            display_certificate_table(df, "API")

        with tab2:
            display_certificate_table(df, "Console")

        st.divider()

        st.subheader("Certificate Expiry Alerts")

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
                "No certificates are within the 90-day alert window."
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
                    "cluster_name": "Cluster Name",
                    "certificate_type": "Certificate Type"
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
                + latest.strftime("%Y-%m-%d %H:%M UTC")
            )

        st.caption(
            "Dashboard refreshes every 5 minutes while open. "
            "Certificate endpoints are rechecked after 6 hours."
        )

    live_dashboard()


# =========================================================
# API CERTIFICATES
# =========================================================

elif page == "API Certificates":

    st.title("🔐 API Certificate Monitoring")

    df = prepare_dashboard_data()

    if df.empty:
        st.info("No certificate data available.")
    else:
        display_certificate_table(df, "API")


# =========================================================
# CONSOLE CERTIFICATES
# =========================================================

elif page == "Console Certificates":

    st.title("🌐 Console Certificate Monitoring")

    df = prepare_dashboard_data()

    if df.empty:
        st.info("No certificate data available.")
    else:
        display_certificate_table(df, "Console")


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

        st.subheader("Upload Cluster Excel")

        st.info(
            "Upload Excel once. Cluster URLs are saved "
            "in the local SQLite database."
        )

        uploaded_file = st.file_uploader(
            "Choose Excel file",
            type=["xlsx", "xls"]
        )

        if uploaded_file is not None:

            try:
                excel = pd.ExcelFile(uploaded_file)

                if len(excel.sheet_names) < 2:
                    st.error(
                        "Excel must contain at least two sheets."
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

                    required_console = {
                        "Cluster Name",
                        "Console URL"
                    }

                    required_api = {
                        "Cluster Name",
                        "API URL"
                    }

                    valid_console = required_console.issubset(
                        console_df.columns
                    )

                    valid_api = required_api.issubset(
                        api_df.columns
                    )

                    if not valid_console or not valid_api:
                        st.error(
                            "Invalid Excel format. "
                            "Sheet 1 requires Cluster Name and Console URL. "
                            "Sheet 2 requires Cluster Name and API URL."
                        )

                    else:
                        st.success("Excel format validated.")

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

                        if st.button("Save Cluster Details"):

                            saved = 0
                            errors = []

                            for cert_type, frame, url_column in [
                                (
                                    "Console",
                                    console_df,
                                    "Console URL"
                                ),
                                (
                                    "API",
                                    api_df,
                                    "API URL"
                                )
                            ]:

                                for row_number, row in frame.iterrows():

                                    name = row["Cluster Name"]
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
                                            f"{cert_type} row "
                                            f"{row_number + 2}: {exc}"
                                        )

                            st.success(
                                f"Saved or updated {saved} endpoints."
                            )

                            for error in errors:
                                st.error(error)

            except Exception as exc:
                st.error(f"Excel processing failed: {exc}")

    # -----------------------------------------------------
    # ADD / UPDATE
    # -----------------------------------------------------

    with tab2:

        st.subheader("Add or Update Cluster")

        with st.form("cluster_form"):

            name = st.text_input("Cluster Name")

            cert_type = st.selectbox(
                "Certificate Type",
                ["API", "Console"]
            )

            url = st.text_input(
                "Endpoint URL",
                placeholder="https://api.example.com:6443"
            )

            submitted = st.form_submit_button(
                "Save Cluster"
            )

            if submitted:
                try:
                    save_cluster(
                        name,
                        cert_type,
                        url
                    )

                    st.success("Cluster saved successfully.")

                except Exception as exc:
                    st.error(str(exc))

    # -----------------------------------------------------
    # VIEW / DELETE
    # -----------------------------------------------------

    with tab3:

        st.subheader("Configured Clusters")

        clusters = load_clusters()

        if clusters.empty:
            st.info("No clusters configured.")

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
                    f"{row['endpoint_url']}"
                ): int(row["id"])
                for _, row in clusters.iterrows()
            }

            selected = st.selectbox(
                "Select cluster endpoint to delete",
                list(options.keys())
            )

            confirm = st.checkbox(
                "I confirm that I want to delete this endpoint."
            )

            if st.button("Delete Selected Endpoint"):

                if not confirm:
                    st.warning(
                        "Please confirm deletion."
                    )

                else:
                    delete_cluster(options[selected])
                    st.success("Endpoint deleted.")
                    st.rerun()


# =========================================================
# DOWNLOAD REPORTS
# =========================================================

elif page == "Download Reports":

    st.title("📥 Download Certificate Reports")

    df = prepare_dashboard_data()

    if df.empty:
        st.warning("No certificate data available.")

    else:
        report = create_excel_report(df)

        st.download_button(
            label="Download Excel Certificate Report",
            data=report,
            file_name=(
                "VCC_Certificate_Report_"
                + datetime.now(timezone.utc).strftime("%Y%m%d")
                + ".xlsx"
            ),
            mime=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            )
        )

        st.success("Report is ready for download.")


# =========================================================
# SETTINGS
# =========================================================

elif page == "Settings":

    st.title("⚙️ Settings")

    st.subheader("Monitoring Configuration")

    st.write(
        f"Certificate check interval: "
        f"{CHECK_INTERVAL_HOURS} hours"
    )

    st.write("Dashboard refresh interval: 5 minutes")

    st.write("Certificate expiry thresholds:")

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
        "This local version checks certificates while "
        "the dashboard is open. For unattended monitoring "
        "in OpenShift, use a separate scheduled worker "
        "or CronJob."
    )
