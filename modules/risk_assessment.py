"""
Risk Assessment Module
Assigns risk weights to each security factor,
calculates a composite security health score (0-100),
and categorizes risk as Low, Medium, High, or Critical.
"""

from datetime import datetime


RISK_WEIGHTS = {
    "firewall":   {"weight": 25, "label": "Firewall Protection"},
    "antivirus":  {"weight": 20, "label": "Antivirus / EDR"},
    "processes":  {"weight": 15, "label": "Suspicious Processes"},
    "ports":      {"weight": 15, "label": "Open Port Exposure"},
    "network":    {"weight": 10, "label": "Network Connections"},
    "usb":        {"weight": 5,  "label": "USB Devices"},
    "updates":    {"weight": 10, "label": "Software Updates"},
}

RISK_CATEGORIES = [
    {"label": "Critical", "min": 0,  "max": 30,  "color": "#ff0040", "icon": "fa-skull-crossbones"},
    {"label": "High",     "min": 30, "max": 55,  "color": "#ff6600", "icon": "fa-exclamation-triangle"},
    {"label": "Medium",   "min": 55, "max": 75,  "color": "#ffcc00", "icon": "fa-exclamation-circle"},
    {"label": "Low",      "min": 75, "max": 101, "color": "#00ff88", "icon": "fa-shield-alt"},
]


def calculate_score(scan_results: dict) -> dict:
    """
    Calculate the security health score from raw scan results.

    Returns a dict with:
      - score (0-100)
      - risk_category (Low / Medium / High / Critical)
      - factor_breakdown  (per-factor penalty and max)
      - recommendations
      - summary
    """
    total_penalty = 0
    factor_breakdown = []
    recommendations = []

    for key, meta in RISK_WEIGHTS.items():
        module_data = scan_results.get(key, {})
        raw_risk = module_data.get("risk_weight", 0)
        max_weight = meta["weight"]
        penalty = min(raw_risk, max_weight)
        total_penalty += penalty

        factor_breakdown.append({
            "key": key,
            "label": meta["label"],
            "max_weight": max_weight,
            "penalty": penalty,
            "score": max_weight - penalty,
            "pct": round((max_weight - penalty) / max_weight * 100, 1),
        })

        rec = _get_recommendation(key, module_data)
        if rec:
            recommendations.append(rec)

    raw_score = max(0, 100 - total_penalty)
    score = round(raw_score, 1)
    category = _categorize(score)

    return {
        "score": score,
        "total_penalty": total_penalty,
        "risk_category": category["label"],
        "risk_color": category["color"],
        "risk_icon": category["icon"],
        "factor_breakdown": factor_breakdown,
        "recommendations": recommendations,
        "timestamp": datetime.now().isoformat(),
        "summary": _build_summary(score, category, factor_breakdown, recommendations),
    }


def _categorize(score: float) -> dict:
    for cat in RISK_CATEGORIES:
        if cat["min"] <= score < cat["max"]:
            return cat
    return RISK_CATEGORIES[-1]


def _get_recommendation(key: str, data: dict) -> dict | None:
    if key == "firewall" and not data.get("active", True):
        return {
            "severity": "Critical",
            "category": "Firewall",
            "issue": "Firewall is disabled",
            "action": "Enable your system firewall immediately via system security settings.",
        }

    if key == "antivirus" and not data.get("active", True):
        return {
            "severity": "High",
            "category": "Antivirus",
            "issue": "No antivirus / EDR detected",
            "action": "Install and enable reputable antivirus software (e.g., Windows Defender, ClamAV, Malwarebytes).",
        }

    if key == "processes" and data.get("suspicious_count", 0) > 0:
        names = [p["name"] for p in data.get("suspicious_processes", [])]
        return {
            "severity": "High",
            "category": "Processes",
            "issue": f"{data['suspicious_count']} suspicious process(es) detected: {', '.join(names[:5])}",
            "action": "Investigate and terminate suspicious processes. Run a full malware scan.",
        }

    if key == "ports" and data.get("suspicious_count", 0) > 0:
        ports = [str(p["port"]) for p in data.get("suspicious_ports", [])]
        return {
            "severity": "High",
            "category": "Open Ports",
            "issue": f"Suspicious open ports detected: {', '.join(ports)}",
            "action": "Close or firewall suspicious ports immediately. Review all listening services.",
        }

    if key == "ports" and data.get("open_count", 0) > 15:
        return {
            "severity": "Medium",
            "category": "Open Ports",
            "issue": f"{data['open_count']} open ports detected (attack surface is large)",
            "action": "Close unnecessary ports. Follow the principle of least privilege for network services.",
        }

    if key == "network" and data.get("suspicious_count", 0) > 0:
        return {
            "severity": "High",
            "category": "Network",
            "issue": f"{data['suspicious_count']} suspicious network connection(s) detected",
            "action": "Investigate outbound connections. Check for data exfiltration or C2 communication.",
        }

    if key == "updates" and data.get("updates_available", False):
        count = data.get("pending_count", 0)
        severity = "High" if count > 10 else "Medium"
        return {
            "severity": severity,
            "category": "Updates",
            "issue": f"{count} software update(s) pending",
            "action": "Apply all pending security updates to patch known vulnerabilities.",
        }

    return None


def _build_summary(score: float, category: dict, breakdown: list, recs: list) -> str:
    good = [b["label"] for b in breakdown if b["pct"] == 100]
    bad = [b["label"] for b in breakdown if b["pct"] < 60]

    parts = [
        f"Security Health Score: {score}/100 — {category['label']} Risk.",
    ]
    if good:
        parts.append(f"Passing controls: {', '.join(good)}.")
    if bad:
        parts.append(f"Failing controls requiring attention: {', '.join(bad)}.")
    parts.append(f"{len(recs)} recommendation(s) generated.")
    return " ".join(parts)


def extract_ml_features(scan_results: dict) -> list:
    """
    Extract a flat numeric feature vector from scan results for ML inference.
    Feature order must match training data (see ml/train_model.py).
    """
    firewall = scan_results.get("firewall", {})
    antivirus = scan_results.get("antivirus", {})
    processes = scan_results.get("processes", {})
    ports = scan_results.get("ports", {})
    network = scan_results.get("network", {})
    usb = scan_results.get("usb", {})
    updates = scan_results.get("updates", {})

    features = [
        int(firewall.get("active", False)),
        int(antivirus.get("active", False)),
        processes.get("total_count", 0),
        processes.get("suspicious_count", 0),
        ports.get("open_count", 0),
        ports.get("suspicious_count", 0),
        network.get("total", 0),
        network.get("external_count", 0),
        network.get("suspicious_count", 0),
        usb.get("count", 0),
        int(updates.get("updates_available", False)),
        updates.get("pending_count", 0),
    ]
    return features
