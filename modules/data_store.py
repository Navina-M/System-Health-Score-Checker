"""
Data Store Module
JSON file-based storage for scan history, reports, and risk results.
No SQLite or external database required.
"""

import json
import os
import uuid
from datetime import datetime
from pathlib import Path


DATA_DIR = Path(__file__).parent.parent / "data"
SCANS_FILE = DATA_DIR / "scans.json"
REPORTS_FILE = DATA_DIR / "reports.json"


def _ensure_data_dir():
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _load_json(filepath: Path) -> list:
    if filepath.exists():
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return []
    return []


def _save_json(filepath: Path, data: list):
    _ensure_data_dir()
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)


def save_scan(scan_data: dict, assessment: dict, ml_result: dict | None = None) -> str:
    """Save a completed scan with its assessment to persistent storage."""
    records = _load_json(SCANS_FILE)

    record = {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now().isoformat(),
        "score": assessment.get("score", 0),
        "risk_category": assessment.get("risk_category", "Unknown"),
        "risk_color": assessment.get("risk_color", "#ffffff"),
        "total_penalty": assessment.get("total_penalty", 0),
        "recommendations_count": len(assessment.get("recommendations", [])),
        "summary": assessment.get("summary", ""),
        "factor_breakdown": assessment.get("factor_breakdown", []),
        "recommendations": assessment.get("recommendations", []),
        "ml_prediction": ml_result,
        "system": {
            "platform": scan_data.get("platform", ""),
            "hostname": scan_data.get("hostname", ""),
            "firewall_active": scan_data.get("firewall", {}).get("active", False),
            "antivirus_active": scan_data.get("antivirus", {}).get("active", False),
            "suspicious_processes": scan_data.get("processes", {}).get("suspicious_count", 0),
            "open_ports": scan_data.get("ports", {}).get("open_count", 0),
            "suspicious_ports": scan_data.get("ports", {}).get("suspicious_count", 0),
            "network_connections": scan_data.get("network", {}).get("total", 0),
            "usb_devices": scan_data.get("usb", {}).get("count", 0),
            "pending_updates": scan_data.get("updates", {}).get("pending_count", 0),
        }
    }

    records.insert(0, record)
    records = records[:100]
    _save_json(SCANS_FILE, records)
    return record["id"]


def get_all_scans(limit: int = 50) -> list:
    """Retrieve scan history, most recent first."""
    records = _load_json(SCANS_FILE)
    return records[:limit]


def get_scan_by_id(scan_id: str) -> dict | None:
    """Retrieve a specific scan by ID."""
    records = _load_json(SCANS_FILE)
    for r in records:
        if r.get("id") == scan_id:
            return r
    return None


def save_report(scan_id: str, pdf_path: str, summary: str) -> str:
    """Record a generated PDF report."""
    records = _load_json(REPORTS_FILE)

    record = {
        "id": str(uuid.uuid4()),
        "scan_id": scan_id,
        "generated_at": datetime.now().isoformat(),
        "pdf_path": pdf_path,
        "summary": summary,
    }
    records.insert(0, record)
    records = records[:50]
    _save_json(REPORTS_FILE, records)
    return record["id"]


def get_all_reports(limit: int = 20) -> list:
    """Retrieve all generated reports."""
    records = _load_json(REPORTS_FILE)
    return records[:limit]


def get_score_history(limit: int = 30) -> list:
    """Return timestamps and scores for trend chart."""
    scans = _load_json(SCANS_FILE)[:limit]
    return [
        {"timestamp": s["timestamp"], "score": s["score"], "category": s["risk_category"]}
        for s in reversed(scans)
    ]


def get_statistics() -> dict:
    """Return aggregate statistics across all scans."""
    scans = _load_json(SCANS_FILE)
    if not scans:
        return {
            "total_scans": 0,
            "avg_score": 0,
            "min_score": 0,
            "max_score": 0,
            "category_counts": {},
            "last_scan": None
        }

    scores = [s["score"] for s in scans]
    category_counts = {}
    for s in scans:
        cat = s.get("risk_category", "Unknown")
        category_counts[cat] = category_counts.get(cat, 0) + 1

    return {
        "total_scans": len(scans),
        "avg_score": round(sum(scores) / len(scores), 1),
        "min_score": min(scores),
        "max_score": max(scores),
        "category_counts": category_counts,
        "last_scan": scans[0]["timestamp"] if scans else None
    }
