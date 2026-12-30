import asyncio
import csv
import io
import json
import os
import random
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Annotated

import httpx
from azure.storage.blob import (
    BlobSasPermissions,
    BlobServiceClient,
    ContentSettings,
    generate_blob_sas,
)
from semantic_kernel.functions import kernel_function

MAX_INLINE_RECORDS = 25
PREVIEW_COUNT = 10
SAS_EXPIRY_MINUTES = 60


def _upload_csv_and_sign(
    records: list[dict],
    conn_str: str,
    container_name: str,
    prefix: str = "entra-audit",
) -> str:
    """Serialize records to CSV, upload to Blob Storage, and return a read-only SAS URL."""
    fieldnames = list(dict.fromkeys(k for row in records for k in row.keys()))
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(records)
    csv_bytes = buf.getvalue().encode("utf-8")

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    blob_name = f"{prefix}-{timestamp}-{uuid.uuid4().hex[:8]}.csv"

    service = BlobServiceClient.from_connection_string(conn_str)
    blob_client = service.get_blob_client(container=container_name, blob=blob_name)
    blob_client.upload_blob(
        csv_bytes,
        overwrite=True,
        content_settings=ContentSettings(content_type="text/csv"),
    )

    sas_token = generate_blob_sas(
        account_name=service.account_name,
        container_name=container_name,
        blob_name=blob_name,
        account_key=service.credential.account_key,
        permission=BlobSasPermissions(read=True),
        expiry=datetime.now(timezone.utc) + timedelta(minutes=SAS_EXPIRY_MINUTES),
    )
    return f"{blob_client.url}?{sas_token}"


async def guard_large_payload(
    records: list[dict],
    conn_str: str,
    container_name: str = "risk-exports",
    sort_field: str = "risk_score",
    category_field: str = "risk_level",
) -> dict:
    """Pass small datasets inline; offload large datasets to Blob Storage + return summary."""
    total = len(records)
    if total <= MAX_INLINE_RECORDS:
        return {"mode": "inline", "total_records": total, "records": records}

    # Exact counts computed in Python (never guessed by the LLM)
    breakdown = dict(Counter(r.get(category_field, "UNKNOWN") for r in records))
    sorted_records = sorted(
        records, key=lambda r: r.get(sort_field, 0), reverse=True
    )
    top_preview = sorted_records[:PREVIEW_COUNT]

    # Offload blocking Blob upload to a worker thread so FastAPI stays responsive
    download_url = await asyncio.to_thread(
        _upload_csv_and_sign, sorted_records, conn_str, container_name
    )

    return {
        "mode": "exported_to_blob",
        "total_records": total,
        "summary_by_risk_level": breakdown,
        "top_records_preview": top_preview,
        "full_export_csv_url": download_url,
        "link_expires_in_minutes": SAS_EXPIRY_MINUTES,
        "note": (
            f"Payload contained {total} records (above inline limit of {MAX_INLINE_RECORDS}). "
            "Present the summary and top preview to the user and provide full_export_csv_url."
        ),
    }


def _generate_mock_tenant_apps(count: int = 10000) -> list[dict]:
    """Synthetic 10k Entra app dataset for testing the guardrail before wiring a bulk DB."""
    rng = random.Random(42)
    owners = ["IAM-Team", "Finance-IT", "HR-Platform", "Sales-Ops", "Data-Eng", "SecOps"]
    perms = [
        "Directory.ReadWrite.All",
        "Mail.ReadWrite",
        "User.Read.All",
        "Sites.Read.All",
        "Application.ReadWrite.All",
    ]
    rows = []
    for i in range(1, count + 1):
        roll = rng.random()
        if roll < 0.005:
            level, score = "CRITICAL", rng.randint(90, 100)
        elif roll < 0.04:
            level, score = "HIGH", rng.randint(70, 89)
        elif roll < 0.20:
            level, score = "MEDIUM", rng.randint(40, 69)
        else:
            level, score = "LOW", rng.randint(5, 39)
        rows.append(
            {
                "app_name": f"Entra-App-{i:05d}",
                "risk_level": level,
                "risk_score": score,
                "owner": rng.choice(owners),
                "top_permission": rng.choice(perms),
                "secret_age_days": rng.randint(10, 420),
            }
        )
    return rows


class BulkAuditPlugin:
    def __init__(self, storage_conn_str: str, container_name: str = "risk-exports"):
        self.storage_conn_str = storage_conn_str
        self.container_name = container_name
        self.bulk_api_url = os.environ.get("BULK_RISK_API_URL", "")
        self.func_key = os.environ.get("FUNC_KEY_GET_RISK", "")

    @kernel_function(
        name="audit_tenant_applications",
        description=(
            "Audit all Entra ID applications across the tenant (potentially thousands of records), "
            "optionally filtered by risk_level (CRITICAL, HIGH, MEDIUM, LOW) or owner. "
            "Automatically summarizes large results and generates a downloadable CSV link."
        ),
    )
    async def audit_tenant_applications(
        self,
        risk_level: Annotated[
            str, "Optional filter: CRITICAL, HIGH, MEDIUM, LOW, or ALL"
        ] = "ALL",
        owner: Annotated[str, "Optional owner team filter, or empty for all"] = "",
    ) -> str:
        # 1. Fetch from real bulk API/DB if configured, else use 10,000-record test dataset
        if self.bulk_api_url:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.get(
                    self.bulk_api_url,
                    headers={"x-functions-key": self.func_key},
                )
                resp.raise_for_status()
                records = resp.json()
        else:
            records = _generate_mock_tenant_apps(10000)

        # 2. Push filtering down before guardrail / LLM
        if risk_level and risk_level.upper() != "ALL":
            records = [
                r for r in records if r.get("risk_level", "").upper() == risk_level.upper()
            ]
        if owner:
            records = [
                r for r in records if owner.lower() in r.get("owner", "").lower()
            ]

        # 3. Apply size guardrail + Blob CSV export
        guarded = await guard_large_payload(
            records=records,
            conn_str=self.storage_conn_str,
            container_name=self.container_name,
        )
        return json.dumps(guarded)