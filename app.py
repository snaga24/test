
import os
import json
import urllib.request
import urllib.error
from io import BytesIO

import pandas as pd
from flask import jsonify

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EXCEL_FILE = os.path.join(BASE_DIR, "clusters.xlsx")

API_SHEET = "API Certificates"
CONSOLE_SHEET = "Console Certificates"

REQUIRED_COLUMNS = [
    "Cluster Name",
    "URL",
    "Expire Year",
    "Expire Month",
    "Expire Date",
    "Days Left",
    "Status",
    "Last Checked UTC",
]


def get_workbook_source():
    """
    Use a GitHub raw Excel URL when configured.
    Otherwise, read the local clusters.xlsx file.
    """
    github_url = os.getenv("CERTIFICATE_WORKBOOK_URL")
    github_token = os.getenv("GITHUB_TOKEN")

    if github_url:
        headers = {"User-Agent": "VCC-Certificate-Dashboard"}

        if github_token:
            headers["Authorization"] = f"Bearer {github_token}"

        request = urllib.request.Request(
            github_url,
            headers=headers
        )

        with urllib.request.urlopen(request, timeout=30) as response:
            return BytesIO(response.read())

    if not os.path.exists(EXCEL_FILE):
        raise FileNotFoundError(
            f"Excel workbook not found: {EXCEL_FILE}"
        )

    return EXCEL_FILE


def clean_value(value):
    """Convert pandas values into JSON-safe Python values."""
    if pd.isna(value):
        return None

    if hasattr(value, "item"):
        value = value.item()

    if isinstance(value, float) and value.is_integer():
        return int(value)

    return value


def read_certificate_sheet(workbook, sheet_name, certificate_type):
    df = pd.read_excel(
        workbook,
        sheet_name=sheet_name,
        engine="openpyxl"
    )

    # Remove accidental spaces from Excel column headings.
    df.columns = [str(column).strip() for column in df.columns]

    missing = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"{sheet_name} is missing columns: {missing}"
        )

    records = []

    for _, row in df.iterrows():
        record = {
            "certificate_type": certificate_type,
            "cluster_name": clean_value(row["Cluster Name"]),
            "url": clean_value(row["URL"]),
            "expire_year": clean_value(row["Expire Year"]),
            "expire_month": clean_value(row["Expire Month"]),
            "expire_date": clean_value(row["Expire Date"]),
            "days_left": clean_value(row["Days Left"]),
            "status": clean_value(row["Status"]),
            "last_checked": clean_value(row["Last Checked UTC"]),
            "error": None,
        }

        records.append(record)

    return records


def get_certificates():
    """
    Read API and Console certificates from their respective
    worksheets and return one combined list.
    """
    workbook = get_workbook_source()

    api_certificates = read_certificate_sheet(
        workbook,
        API_SHEET,
        "API"
    )

    console_certificates = read_certificate_sheet(
        workbook,
        CONSOLE_SHEET,
        "Console"
    )

    certificates = api_certificates + console_certificates

    for index, certificate in enumerate(certificates, start=1):
        certificate["id"] = index

    return certificates


@app.route("/api/certificates", methods=["GET"])
def api_certificates():
    try:
        certificates = get_certificates()
        return jsonify(certificates), 200

    except Exception as exc:
        app.logger.exception("Failed to load certificate workbook")

        return jsonify({
            "error": "Failed to load certificate data",
            "details": str(exc)
        }), 500
