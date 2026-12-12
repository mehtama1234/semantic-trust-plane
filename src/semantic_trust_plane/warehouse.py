from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path


def _iso_hours_ago(hours: float) -> str:
    dt = datetime.now(timezone.utc) - timedelta(hours=hours)
    return dt.replace(microsecond=0).isoformat()


def init_warehouse(
    db_path: str | Path = ":memory:",
    *,
    finance_age_hours: float = 2.0,
    inventory_age_hours: float = 1.5,
) -> sqlite3.Connection:
    """Create and seed a deterministic Finance + Supply Chain warehouse in SQLite.

    Includes realistic traps that OKF + Ossie + RLS must handle:
    - Internal test accounts (`is_internal_test = 1`) that must be excluded
    - Unposted draft ledger rows (`status = 'DRAFT'`) that must be excluded
    - Multi-org rows (`org-us`, `org-eu`) enforced via per-request RLS
    - Inactive warehouses and test SKUs that must be excluded
    - Sensitive PII columns (`customer_email`, `tax_id`) that must never leak
    """
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.executescript(
        """
        DROP TABLE IF EXISTS fact_ledger;
        DROP TABLE IF EXISTS dim_accounts;
        DROP TABLE IF EXISTS fact_inventory;
        DROP TABLE IF EXISTS dim_warehouses;

        CREATE TABLE dim_accounts (
            account_id TEXT PRIMARY KEY,
            account_name TEXT NOT NULL,
            segment TEXT NOT NULL,
            region TEXT NOT NULL,
            org_id TEXT NOT NULL,
            is_internal_test INTEGER NOT NULL DEFAULT 0,
            customer_email TEXT NOT NULL,
            tax_id TEXT NOT NULL
        );

        CREATE TABLE fact_ledger (
            ledger_id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL,
            org_id TEXT NOT NULL,
            fiscal_quarter TEXT NOT NULL,
            status TEXT NOT NULL,
            gross_amount REAL NOT NULL,
            refund_amount REAL NOT NULL,
            cogs_amount REAL NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (account_id) REFERENCES dim_accounts(account_id)
        );

        CREATE TABLE dim_warehouses (
            warehouse_id TEXT PRIMARY KEY,
            warehouse_code TEXT NOT NULL,
            region TEXT NOT NULL,
            org_id TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE fact_inventory (
            inv_id TEXT PRIMARY KEY,
            warehouse_id TEXT NOT NULL,
            org_id TEXT NOT NULL,
            sku_id TEXT NOT NULL,
            sku_category TEXT NOT NULL,
            on_hand_qty INTEGER NOT NULL,
            unit_cost_usd REAL NOT NULL,
            days_of_supply INTEGER NOT NULL,
            safety_threshold_days INTEGER NOT NULL,
            is_test_sku INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (warehouse_id) REFERENCES dim_warehouses(warehouse_id)
        );
        """
    )

    fin_ts = _iso_hours_ago(finance_age_hours)
    inv_ts = _iso_hours_ago(inventory_age_hours)

    accounts = [
        ("ACC-101", "Apex Global Corp", "Enterprise", "NA", "org-us", 0, "cfo@apex.example", "US-99-001"),
        ("ACC-102", "Vanguard Systems", "Enterprise", "NA", "org-us", 0, "ap@vanguard.example", "US-99-002"),
        ("ACC-103", "BrightPath Retail", "SMB", "NA", "org-us", 0, "billing@brightpath.example", "US-99-003"),
        ("ACC-104", "Oakwood Clinic", "SMB", "NA", "org-us", 0, "ops@oakwood.example", "US-99-004"),
        ("ACC-TEST", "QA Internal Sandbox", "Enterprise", "NA", "org-us", 1, "qa@internal.local", "TEST-000"),
        ("ACC-201", "Nordic Grid AB", "Enterprise", "EU", "org-eu", 0, "finance@nordic.example", "EU-88-101"),
        ("ACC-202", "Rhein Logistics GmbH", "SMB", "EU", "org-eu", 0, "ap@rhein.example", "EU-88-102"),
    ]
    cur.executemany(
        "INSERT INTO dim_accounts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        accounts,
    )

    # For org-us in Q3-2026:
    # Enterprise POSTED non-test: (1_600_000 - 100_000) + (1_050_000 - 50_000) = 2_500_000.00
    # SMB POSTED non-test: (1_000_000 - 50_000) + (800_000 - 50_000) = 1_700_000.00
    # Total org-us Q3-2026 Net Revenue = $4,200,000.00 ($4.2M!)
    # Traps that MUST be excluded:
    #   - LED-005: Internal test account ($999,000)
    #   - LED-006: DRAFT entry ($450,000)
    #   - LED-007/008: org-eu rows (isolated by RLS for org-us analysts)
    ledger = [
        ("LED-001", "ACC-101", "org-us", "Q3-2026", "POSTED", 1_600_000.0, 100_000.0, 450_000.0, fin_ts),
        ("LED-002", "ACC-102", "org-us", "Q3-2026", "POSTED", 1_050_000.0, 50_000.0, 300_000.0, fin_ts),
        ("LED-003", "ACC-103", "org-us", "Q3-2026", "POSTED", 1_000_000.0, 50_000.0, 380_000.0, fin_ts),
        ("LED-004", "ACC-104", "org-us", "Q3-2026", "POSTED", 800_000.0, 50_000.0, 290_000.0, fin_ts),
        ("LED-005", "ACC-TEST", "org-us", "Q3-2026", "POSTED", 999_000.0, 0.0, 0.0, fin_ts),
        ("LED-006", "ACC-101", "org-us", "Q3-2026", "DRAFT", 450_000.0, 0.0, 100_000.0, fin_ts),
        ("LED-007", "ACC-201", "org-eu", "Q3-2026", "POSTED", 1_300_000.0, 100_000.0, 360_000.0, fin_ts),
        ("LED-008", "ACC-202", "org-eu", "Q3-2026", "POSTED", 650_000.0, 50_000.0, 210_000.0, fin_ts),
    ]
    cur.executemany(
        "INSERT INTO fact_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ledger,
    )

    warehouses = [
        ("WH-US-1", "DFW-01", "NA", "org-us", 1),
        ("WH-US-2", "ORD-02", "NA", "org-us", 1),
        ("WH-US-OLD", "DET-99", "NA", "org-us", 0),
        ("WH-EU-1", "FRA-01", "EU", "org-eu", 1),
    ]
    cur.executemany("INSERT INTO dim_warehouses VALUES (?, ?, ?, ?, ?)", warehouses)

    inventory = [
        ("INV-01", "WH-US-1", "org-us", "SKU-GPU-1", "Compute", 120, 450.0, 5, 14, 0, inv_ts),   # at risk: 54,000
        ("INV-02", "WH-US-1", "org-us", "SKU-PSU-2", "Power", 300, 80.0, 22, 14, 0, inv_ts),     # safe: 0
        ("INV-03", "WH-US-2", "org-us", "SKU-NIC-3", "Network", 200, 150.0, 7, 10, 0, inv_ts),   # at risk: 30,000
        ("INV-04", "WH-US-2", "org-us", "SKU-TST-9", "Compute", 500, 999.0, 1, 14, 1, inv_ts),   # test SKU (excluded)
        ("INV-05", "WH-US-OLD", "org-us", "SKU-OLD-1", "Power", 400, 100.0, 2, 14, 0, inv_ts),   # inactive WH (excluded)
        ("INV-06", "WH-EU-1", "org-eu", "SKU-EU-1", "Compute", 100, 500.0, 4, 14, 0, inv_ts),    # org-eu at risk: 50,000
    ]
    cur.executemany(
        "INSERT INTO fact_inventory VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        inventory,
    )

    conn.commit()
    return conn
