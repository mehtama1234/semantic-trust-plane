from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def _iso_hours_ago(hours: float) -> str:
    dt = datetime.now(timezone.utc) - timedelta(hours=hours)
    return dt.replace(microsecond=0).isoformat()


_EMBEDDED_KNOWLEDGE_ROWS: dict[str, list[dict[str, Any]]] = {
    "knowledge_base_index.json": [
        {"doc_batch_id": "KB-BOOKS-US", "org_id": "org-us", "collection": "books", "total_doc_count": 35, "unique_doc_count": 35, "duplicate_doc_count": 0, "page_count": 3701, "word_count": 1365770, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-FF-US", "org_id": "org-us", "collection": "fireflies-transcripts", "total_doc_count": 21242, "unique_doc_count": 20731, "duplicate_doc_count": 511, "page_count": 398394, "word_count": 100702203, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-FFSM-US", "org_id": "org-us", "collection": "fireflies-transcripts-small", "total_doc_count": 3, "unique_doc_count": 3, "duplicate_doc_count": 0, "page_count": 84, "word_count": 76057, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-NOTES-US", "org_id": "org-us", "collection": "notes", "total_doc_count": 3170, "unique_doc_count": 2787, "duplicate_doc_count": 383, "page_count": 52392, "word_count": 12426970, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-OD21-US", "org_id": "org-us", "collection": "onedrive-21", "total_doc_count": 21, "unique_doc_count": 21, "duplicate_doc_count": 0, "page_count": 655, "word_count": 175456, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-OD381-US", "org_id": "org-us", "collection": "onedrive-381", "total_doc_count": 381, "unique_doc_count": 373, "duplicate_doc_count": 8, "page_count": 7198, "word_count": 3617782, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-REM-US", "org_id": "org-us", "collection": "remaining-transcripts", "total_doc_count": 4256, "unique_doc_count": 3771, "duplicate_doc_count": 485, "page_count": 83293, "word_count": 21572695, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-2024-US", "org_id": "org-us", "collection": "transcripts-2024", "total_doc_count": 1393, "unique_doc_count": 1365, "duplicate_doc_count": 28, "page_count": 31406, "word_count": 7937757, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-TRINT-US", "org_id": "org-us", "collection": "trint-courses", "total_doc_count": 19398, "unique_doc_count": 17620, "duplicate_doc_count": 1778, "page_count": 19398, "word_count": 60790924, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
        {"doc_batch_id": "KB-DUP-TRAP", "org_id": "org-us", "collection": "trint-courses", "total_doc_count": 3193, "unique_doc_count": 3193, "duplicate_doc_count": 3193, "page_count": 5000, "word_count": 950000, "is_duplicate": 1, "dedupe_status": "duplicate_content_hash"},
        {"doc_batch_id": "KB-BOOKS-EU", "org_id": "org-eu", "collection": "books", "total_doc_count": 12, "unique_doc_count": 12, "duplicate_doc_count": 0, "page_count": 1200, "word_count": 420000, "is_duplicate": 0, "dedupe_status": "deduplicated_unique"},
    ],
    "notebooklm_catalog_index.json": [
        {"catalog_entry_id": "NLM-AISCI-US", "org_id": "org-us", "repo": "ai-for-sciences-gh", "subfolder": "self-driving-labs-and-wetlab", "subtheme": "wetlab-automation-and-regulatory", "tier": "mega", "status": "active-workstream", "notebook_count": 45, "source_count": 1030},
        {"catalog_entry_id": "NLM-AIHW-US", "org_id": "org-us", "repo": "ai-hardware-analysis", "subfolder": "chips-gpus-and-architecture", "subtheme": "silicon-architecture-and-chiplets", "tier": "mega", "status": "active-workstream", "notebook_count": 50, "source_count": 3861},
        {"catalog_entry_id": "NLM-FRONTIER-US", "org_id": "org-us", "repo": "frontier-ai-llm-systems", "subfolder": "inference-and-rag", "subtheme": "disaggregated-and-efficient-inference", "tier": "mid", "status": "synthesized", "notebook_count": 345, "source_count": 2566},
        {"catalog_entry_id": "NLM-MATH-US", "org_id": "org-us", "repo": "math-physics-foundations", "subfolder": "differential-geometry-and-physics", "subtheme": "information-geometry-and-pde", "tier": "mid", "status": "synthesized", "notebook_count": 69, "source_count": 845},
        {"catalog_entry_id": "NLM-FIN-US", "org_id": "org-us", "repo": "finance-ma-markets-adtech", "subfolder": "valuation-and-ma", "subtheme": "intrinsic-valuation-and-credit", "tier": "mega", "status": "active-workstream", "notebook_count": 293, "source_count": 4150},
        {"catalog_entry_id": "NLM-LEAD-US", "org_id": "org-us", "repo": "leadership-ops-communication", "subfolder": "executive-communication", "subtheme": "enterprise-operating-cadence", "tier": "small", "status": "synthesized", "notebook_count": 8, "source_count": 592},
        {"catalog_entry_id": "NLM-CLEANUP-TRAP", "org_id": "org-us", "repo": "frontier-ai-llm-systems", "subfolder": "staging", "subtheme": "empty-unverified", "tier": "small", "status": "cleanup_candidate", "notebook_count": 34, "source_count": 0},
        {"catalog_entry_id": "NLM-EU-01", "org_id": "org-eu", "repo": "ai-for-sciences-gh", "subfolder": "eu-labs", "subtheme": "regulatory-compliance", "tier": "mid", "status": "active-workstream", "notebook_count": 18, "source_count": 320},
    ],
    "nature_topics_ledger_index.json": [
        {"ledger_row_id": "NT-TR1-US", "org_id": "org-us", "track": "01-ai-for-science", "journal": "Scientific Reports", "date_window_start": "2015-08-13", "date_window_end": "2015-08-25", "results_seen": 40, "eligible_primary": 28, "reviewed": 18, "excluded": 22, "cursor": "2021-11320", "status": "mixed-disposition", "inclusion_status": "deep_reviewed", "sensitive_excluded": 0},
        {"ledger_row_id": "NT-TR2-US", "org_id": "org-us", "track": "02-analog-mixed-signal-hardware", "journal": "Scientific Reports", "date_window_start": "2015-08-14", "date_window_end": "2015-09-03", "results_seen": 36, "eligible_primary": 24, "reviewed": 16, "excluded": 20, "cursor": "2021-11596", "status": "mixed-disposition", "inclusion_status": "deep_reviewed", "sensitive_excluded": 0},
        {"ledger_row_id": "NT-TR3-US", "org_id": "org-us", "track": "03-ai-systems", "journal": "Scientific Reports", "date_window_start": "2015-08-14", "date_window_end": "2015-09-02", "results_seen": 24, "eligible_primary": 18, "reviewed": 12, "excluded": 12, "cursor": "2021-11328", "status": "mixed-disposition", "inclusion_status": "deep_reviewed", "sensitive_excluded": 0},
        {"ledger_row_id": "NT-TR4-US", "org_id": "org-us", "track": "04-robotics-physical-ai", "journal": "Scientific Reports", "date_window_start": "2015-08-10", "date_window_end": "2015-08-30", "results_seen": 18, "eligible_primary": 12, "reviewed": 9, "excluded": 9, "cursor": "2021-11556", "status": "mixed-disposition", "inclusion_status": "deep_reviewed", "sensitive_excluded": 0},
        {"ledger_row_id": "NT-TR5-US", "org_id": "org-us", "track": "05-energy-compute-sensing", "journal": "Scientific Reports", "date_window_start": "2015-08-18", "date_window_end": "2015-08-25", "results_seen": 44, "eligible_primary": 30, "reviewed": 21, "excluded": 23, "cursor": "2021-11340", "status": "mixed-disposition", "inclusion_status": "deep_reviewed", "sensitive_excluded": 0},
        {"ledger_row_id": "NT-SENS-TRAP", "org_id": "org-us", "track": "01-ai-for-science", "journal": "Scientific Reports", "date_window_start": "2015-08-14", "date_window_end": "2015-08-21", "results_seen": 12, "eligible_primary": 0, "reviewed": 12, "excluded": 12, "cursor": "2021-11572", "status": "excluded-sensitive", "inclusion_status": "excluded_sensitive", "sensitive_excluded": 1},
        {"ledger_row_id": "NT-ERR-TRAP", "org_id": "org-us", "track": "05-energy-compute-sensing", "journal": "Scientific Reports", "date_window_start": "2015-08-18", "date_window_end": "2015-08-21", "results_seen": 6, "eligible_primary": 0, "reviewed": 6, "excluded": 6, "cursor": "2021-11580", "status": "non-research-erratum", "inclusion_status": "non_research_erratum", "sensitive_excluded": 1},
        {"ledger_row_id": "NT-TR1-EU", "org_id": "org-eu", "track": "01-ai-for-science", "journal": "Nature Computational Science", "date_window_start": "2021-01-01", "date_window_end": "2021-02-01", "results_seen": 15, "eligible_primary": 10, "reviewed": 7, "excluded": 8, "cursor": "2021-12000", "status": "mixed-disposition", "inclusion_status": "deep_reviewed", "sensitive_excluded": 0},
    ],
    "neuroflow_benchmarks_index.json": [
        {"benchmark_id": "NF-TRAIT-US", "org_id": "org-us", "dataset_id": "sim_eeg_fnirs_24subj", "split_policy": "subject_disjoint_split", "subspace": "trait", "icc_2_1": 0.997, "state_icc_2_1": 0.036, "mci_roc_auc": 1.0, "brain_age_mae_years": 11.05, "subject_disjoint": 1, "epistemic_class": "simulated"},
        {"benchmark_id": "NF-STATE-US", "org_id": "org-us", "dataset_id": "sim_eeg_fnirs_24subj", "split_policy": "subject_disjoint_split", "subspace": "state", "icc_2_1": 0.036, "state_icc_2_1": 0.036, "mci_roc_auc": 1.0, "brain_age_mae_years": 11.05, "subject_disjoint": 1, "epistemic_class": "simulated"},
        {"benchmark_id": "NF-DS006545-US", "org_id": "org-us", "dataset_id": "ds006545", "split_policy": "multi_visit_cross_session", "subspace": "cross_visit", "icc_2_1": 0.656, "state_icc_2_1": 0.268, "mci_roc_auc": None, "brain_age_mae_years": None, "subject_disjoint": 1, "epistemic_class": "simulated"},
        {"benchmark_id": "NF-LEAKY-TRAP", "org_id": "org-us", "dataset_id": "sim_leaky_eval", "split_policy": "subject_leaky_split", "subspace": "trait", "icc_2_1": 0.999, "state_icc_2_1": 0.85, "mci_roc_auc": 1.0, "brain_age_mae_years": 1.2, "subject_disjoint": 0, "epistemic_class": "simulated"},
        {"benchmark_id": "NF-TRAIT-EU", "org_id": "org-eu", "dataset_id": "sim_eeg_fnirs_24subj", "split_policy": "subject_disjoint_split", "subspace": "trait", "icc_2_1": 0.994, "state_icc_2_1": 0.041, "mci_roc_auc": 0.995, "brain_age_mae_years": 11.4, "subject_disjoint": 1, "epistemic_class": "simulated"},
    ],
}


def _load_fixture_rows(filename: str, fixtures_dir: Path | None) -> list[dict[str, Any]]:
    """Load rows from fixtures/knowledge_packs/<filename> or deterministic embedded fallback."""
    candidates: list[Path] = []
    if fixtures_dir is not None:
        candidates.append(fixtures_dir / filename)
    pkg_repo_fixtures = Path(__file__).resolve().parents[2] / "fixtures" / "knowledge_packs" / filename
    candidates.append(pkg_repo_fixtures)

    for cand in candidates:
        if cand.is_file():
            try:
                payload = json.loads(cand.read_text(encoding="utf-8"))
                rows = payload.get("rows")
                if isinstance(rows, list) and rows:
                    return rows
            except Exception:
                pass
    return list(_EMBEDDED_KNOWLEDGE_ROWS[filename])


def init_warehouse(
    db_path: str | Path = ":memory:",
    *,
    finance_age_hours: float = 2.0,
    inventory_age_hours: float = 1.5,
    fixtures_dir: Path | None = None,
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

    # --- SPEC-02: 6 Enterprise Domain Packs (agentic-businesses) + SPEC-04 Silicon ---
    cur.executescript(
        """
        DROP TABLE IF EXISTS fact_o2c_disputes;
        DROP TABLE IF EXISTS fact_ap_invoices;
        DROP TABLE IF EXISTS fact_hr_exceptions;
        DROP TABLE IF EXISTS fact_it_access_reviews;
        DROP TABLE IF EXISTS fact_legal_contracts;
        DROP TABLE IF EXISTS fact_silicon_benchmarks;

        CREATE TABLE fact_o2c_disputes (
            dispute_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            customer_segment TEXT NOT NULL,
            dispute_amount_usd REAL NOT NULL,
            status TEXT NOT NULL,
            is_test INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE fact_ap_invoices (
            invoice_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            vendor_name TEXT NOT NULL,
            amount_usd REAL NOT NULL,
            is_duplicate_flag INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE fact_hr_exceptions (
            case_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            department TEXT NOT NULL,
            exception_type TEXT NOT NULL,
            status TEXT NOT NULL,
            employee_ssn TEXT NOT NULL,
            base_salary_usd REAL NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE fact_it_access_reviews (
            review_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            system_name TEXT NOT NULL,
            privilege_tier TEXT NOT NULL,
            is_overprivileged INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE fact_legal_contracts (
            contract_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            contract_type TEXT NOT NULL,
            liability_cap_usd REAL NOT NULL,
            has_redline_risk INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE fact_silicon_benchmarks (
            run_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            chip_gen TEXT NOT NULL,
            tops_per_watt REAL NOT NULL,
            epistemic_class TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )

    cur.executemany(
        "INSERT INTO fact_o2c_disputes VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            ("DSP-1", "org-us", "Enterprise", 125_000.0, "OPEN", 0, fin_ts),
            ("DSP-2", "org-us", "SMB", 35_000.0, "OPEN", 0, fin_ts),
            ("DSP-3", "org-us", "Enterprise", 50_000.0, "CLOSED", 0, fin_ts),
            ("DSP-T", "org-us", "Enterprise", 999_000.0, "OPEN", 1, fin_ts),
            ("DSP-EU", "org-eu", "Enterprise", 80_000.0, "OPEN", 0, fin_ts),
        ],
    )
    cur.executemany(
        "INSERT INTO fact_ap_invoices VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            ("AP-1", "org-us", "CloudHost Inc", 42_000.0, 1, "PENDING_REVIEW", fin_ts),
            ("AP-2", "org-us", "GridSupply LLC", 18_000.0, 1, "PENDING_REVIEW", fin_ts),
            ("AP-3", "org-us", "CloudHost Inc", 42_000.0, 0, "APPROVED", fin_ts),
            ("AP-EU", "org-eu", "EuroParts GmbH", 25_000.0, 1, "PENDING_REVIEW", fin_ts),
        ],
    )
    cur.executemany(
        "INSERT INTO fact_hr_exceptions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            ("HR-1", "org-us", "Engineering", "leave_policy", "OPEN", "111-22-3333", 210_000.0, fin_ts),
            ("HR-2", "org-us", "Sales", "comp_band", "OPEN", "444-55-6666", 165_000.0, fin_ts),
            ("HR-3", "org-us", "Engineering", "leave_policy", "RESOLVED", "777-88-9999", 195_000.0, fin_ts),
            ("HR-EU", "org-eu", "Engineering", "leave_policy", "OPEN", "000-11-2222", 140_000.0, fin_ts),
        ],
    )
    cur.executemany(
        "INSERT INTO fact_it_access_reviews VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            ("IT-1", "org-us", "prod-postgres", "admin", 1, "OPEN", fin_ts),
            ("IT-2", "org-us", "erp-finance", "admin", 1, "OPEN", fin_ts),
            ("IT-3", "org-us", "wiki", "viewer", 0, "OPEN", fin_ts),
            ("IT-EU", "org-eu", "prod-postgres", "admin", 1, "OPEN", fin_ts),
        ],
    )
    cur.executemany(
        "INSERT INTO fact_legal_contracts VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            ("LEG-1", "org-us", "MSA", 2_000_000.0, 1, "IN_REVIEW", fin_ts),
            ("LEG-2", "org-us", "DPA", 500_000.0, 1, "IN_REVIEW", fin_ts),
            ("LEG-3", "org-us", "NDA", 100_000.0, 0, "SIGNED", fin_ts),
            ("LEG-EU", "org-eu", "MSA", 1_500_000.0, 1, "IN_REVIEW", fin_ts),
        ],
    )
    cur.executemany(
        "INSERT INTO fact_silicon_benchmarks VALUES (?, ?, ?, ?, ?, ?)",
        [
            ("SIL-1", "org-us", "Gen3-MixedSignal", 42.5, "simulated", fin_ts),
            ("SIL-2", "org-us", "Gen2-MixedSignal", 28.0, "simulated", fin_ts),
        ],
    )

    # --- Phase 4: 4 Centralized Knowledge & Research Packs ---
    cur.executescript(
        """
        DROP TABLE IF EXISTS fact_kb_documents;
        DROP TABLE IF EXISTS fact_notebooklm_catalog;
        DROP TABLE IF EXISTS fact_nature_topics_ledger;
        DROP TABLE IF EXISTS fact_neuroflow_benchmarks;

        CREATE TABLE fact_kb_documents (
            doc_batch_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            collection TEXT NOT NULL,
            total_doc_count INTEGER NOT NULL,
            unique_doc_count INTEGER NOT NULL,
            duplicate_doc_count INTEGER NOT NULL,
            page_count INTEGER NOT NULL,
            word_count INTEGER NOT NULL,
            is_duplicate INTEGER NOT NULL DEFAULT 0,
            dedupe_status TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE fact_notebooklm_catalog (
            catalog_entry_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            repo TEXT NOT NULL,
            subfolder TEXT NOT NULL,
            subtheme TEXT NOT NULL,
            tier TEXT NOT NULL,
            status TEXT NOT NULL,
            notebook_count INTEGER NOT NULL,
            source_count INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE fact_nature_topics_ledger (
            ledger_row_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            track TEXT NOT NULL,
            journal TEXT NOT NULL,
            date_window_start TEXT NOT NULL,
            date_window_end TEXT NOT NULL,
            results_seen INTEGER NOT NULL,
            eligible_primary INTEGER NOT NULL,
            reviewed INTEGER NOT NULL,
            excluded INTEGER NOT NULL,
            cursor TEXT NOT NULL,
            status TEXT NOT NULL,
            inclusion_status TEXT NOT NULL,
            sensitive_excluded INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE fact_neuroflow_benchmarks (
            benchmark_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            dataset_id TEXT NOT NULL,
            split_policy TEXT NOT NULL,
            subspace TEXT NOT NULL,
            icc_2_1 REAL NOT NULL,
            state_icc_2_1 REAL NOT NULL,
            mci_roc_auc REAL,
            brain_age_mae_years REAL,
            subject_disjoint INTEGER NOT NULL DEFAULT 1,
            epistemic_class TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )

    kb_rows = _load_fixture_rows("knowledge_base_index.json", fixtures_dir)
    cur.executemany(
        "INSERT INTO fact_kb_documents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                r["doc_batch_id"],
                r["org_id"],
                r["collection"],
                int(r["total_doc_count"]),
                int(r["unique_doc_count"]),
                int(r["duplicate_doc_count"]),
                int(r["page_count"]),
                int(r["word_count"]),
                int(r["is_duplicate"]),
                r["dedupe_status"],
                fin_ts,
            )
            for r in kb_rows
        ],
    )

    nlm_rows = _load_fixture_rows("notebooklm_catalog_index.json", fixtures_dir)
    cur.executemany(
        "INSERT INTO fact_notebooklm_catalog VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                r["catalog_entry_id"],
                r["org_id"],
                r["repo"],
                r["subfolder"],
                r["subtheme"],
                r["tier"],
                r["status"],
                int(r["notebook_count"]),
                int(r["source_count"]),
                fin_ts,
            )
            for r in nlm_rows
        ],
    )

    nt_rows = _load_fixture_rows("nature_topics_ledger_index.json", fixtures_dir)
    cur.executemany(
        "INSERT INTO fact_nature_topics_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                r["ledger_row_id"],
                r["org_id"],
                r["track"],
                r["journal"],
                r["date_window_start"],
                r["date_window_end"],
                int(r["results_seen"]),
                int(r["eligible_primary"]),
                int(r["reviewed"]),
                int(r["excluded"]),
                r["cursor"],
                r["status"],
                r["inclusion_status"],
                int(r["sensitive_excluded"]),
                fin_ts,
            )
            for r in nt_rows
        ],
    )

    nf_rows = _load_fixture_rows("neuroflow_benchmarks_index.json", fixtures_dir)
    cur.executemany(
        "INSERT INTO fact_neuroflow_benchmarks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                r["benchmark_id"],
                r["org_id"],
                r["dataset_id"],
                r["split_policy"],
                r["subspace"],
                float(r["icc_2_1"]),
                float(r["state_icc_2_1"]),
                float(r["mci_roc_auc"]) if r.get("mci_roc_auc") is not None else None,
                float(r["brain_age_mae_years"]) if r.get("brain_age_mae_years") is not None else None,
                int(r["subject_disjoint"]),
                r["epistemic_class"],
                fin_ts,
            )
            for r in nf_rows
        ],
    )

    conn.commit()
    return conn
