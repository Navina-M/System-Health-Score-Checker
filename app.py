"""
Secure Laptop Health Score System
Main Flask application — API routes + static serving.
"""

import os
import json
import threading
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, request, render_template, send_from_directory, abort
from flask_cors import CORS
from werkzeug.utils import secure_filename  # Fix: Added for secure file downloads

from modules.security_monitor import run_full_scan
from modules.risk_assessment import calculate_score, extract_ml_features
from modules.ml_module import predict, get_model_info, train_models, anomaly_score, ML_AVAILABLE
from modules.data_store import (
    save_scan, get_all_scans, get_scan_by_id,
    save_report, get_all_reports, get_score_history, get_statistics
)
from modules.report_generator import generate_pdf_report

app = Flask(__name__, template_folder="templates", static_folder="static")
CORS(app)

_scan_lock = threading.Lock()
_scan_in_progress = False
_latest_scan_result = None


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/health")
def api_health():
    return jsonify({"status": "ok", "timestamp": datetime.now().isoformat()})


@app.route("/api/scan", methods=["POST"])
def run_scan():
    """Trigger a full security scan (blocking)."""
    global _scan_in_progress, _latest_scan_result

    with _scan_lock:
        if _scan_in_progress:
            return jsonify({"error": "Scan already in progress"}), 429
        _scan_in_progress = True

    try:
        scan_data = run_full_scan()
        assessment = calculate_score(scan_data)
        features = extract_ml_features(scan_data)
        
        # Fix: Graceful fallbacks if ML libraries are missing entirely
        if ML_AVAILABLE:
            ml_result = predict(features)
            anomaly = anomaly_score(features)
        else:
            ml_result = {"prediction": "N/A", "probabilities": {}, "confidence": 0.0}
            anomaly = 0.0
            
        scan_id = save_scan(scan_data, assessment, ml_result)

        _latest_scan_result = {
            "scan_id": scan_id,
            "scan_data": scan_data,
            "assessment": assessment,
            "ml_result": ml_result,
            "anomaly": anomaly,
        }

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "score": assessment["score"],
            "risk_category": assessment["risk_category"],
            "risk_color": assessment["risk_color"],
            "risk_icon": assessment["risk_icon"],
            "total_penalty": assessment["total_penalty"],
            "factor_breakdown": assessment["factor_breakdown"],
            "recommendations": assessment["recommendations"],
            "summary": assessment["summary"],
            "ml_result": ml_result,
            "anomaly": anomaly,
            "system": {
                "platform": scan_data.get("platform"),
                "hostname": scan_data.get("hostname"),
                "timestamp": scan_data.get("timestamp"),
                "firewall": scan_data.get("firewall"),
                "antivirus": scan_data.get("antivirus"),
                "processes": {
                    "total_count": scan_data.get("processes", {}).get("total_count", 0),
                    "suspicious_count": scan_data.get("processes", {}).get("suspicious_count", 0),
                    "suspicious_processes": scan_data.get("processes", {}).get("suspicious_processes", []),
                    "top_cpu": scan_data.get("processes", {}).get("top_cpu", []),
                },
                "ports": scan_data.get("ports"),
                "network": scan_data.get("network"),
                "usb": scan_data.get("usb"),
                "updates": scan_data.get("updates"),
            }
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        with _scan_lock:
            _scan_in_progress = False


@app.route("/api/scan/status")
def scan_status():
    return jsonify({
        "in_progress": _scan_in_progress,
        "has_result": _latest_scan_result is not None
    })


@app.route("/api/scans")
def list_scans():
    limit = int(request.args.get("limit", 50))
    scans = get_all_scans(limit)
    return jsonify({"scans": scans, "count": len(scans)})


@app.route("/api/scans/<scan_id>")
def get_scan(scan_id):
    scan = get_scan_by_id(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(scan)


@app.route("/api/history")
def score_history():
    limit = int(request.args.get("limit", 30))
    history = get_score_history(limit)
    return jsonify({"history": history, "count": len(history)})


@app.route("/api/statistics")
def statistics():
    stats = get_statistics()
    return jsonify(stats)


@app.route("/api/report/generate/<scan_id>", methods=["POST"])
def generate_report(scan_id):
    """Generate a PDF report for a specific scan."""
    global _latest_scan_result

    scan_record = get_scan_by_id(scan_id)
    if not scan_record:
        if _latest_scan_result and _latest_scan_result.get("scan_id") == scan_id:
            raw = _latest_scan_result
        else:
            return jsonify({"error": "Scan not found. Run a scan first."}), 404
    else:
        raw = None

    try:
        if raw and raw.get("scan_data"):
            scan_data = raw["scan_data"]
            assessment = raw["assessment"]
            ml_result = raw.get("ml_result")
        else:
            scan_data = {"hostname": scan_record.get("system", {}).get("hostname", "N/A"),
                         "platform": scan_record.get("system", {}).get("platform", "N/A"),
                         "timestamp": scan_record.get("timestamp", "")}
            assessment = {
                "score": scan_record.get("score", 0),
                "risk_category": scan_record.get("risk_category", "Unknown"),
                "risk_color": scan_record.get("risk_color", "#fff"),
                "total_penalty": scan_record.get("total_penalty", 0),
                "factor_breakdown": scan_record.get("factor_breakdown", []),
                "recommendations": scan_record.get("recommendations", []),
                "summary": scan_record.get("summary", ""),
            }
            ml_result = scan_record.get("ml_prediction")

        pdf_path = generate_pdf_report(scan_id, scan_data, assessment, ml_result)
        report_id = save_report(scan_id, pdf_path, assessment.get("summary", ""))

        return jsonify({
            "success": True,
            "report_id": report_id,
            "filename": Path(pdf_path).name,
            "download_url": f"/api/report/download/{Path(pdf_path).name}"
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/report/download/<filename>")
def download_report(filename):
    # Fix: Sanitize filename input to eliminate Path Traversal vulnerabilities
    safe_filename = secure_filename(filename)
    reports_dir = Path(__file__).parent / "reports"
    
    if not (reports_dir / safe_filename).exists():
        abort(404)
    return send_from_directory(str(reports_dir), safe_filename, as_attachment=True)


@app.route("/api/reports")
def list_reports():
    reports = get_all_reports()
    return jsonify({"reports": reports, "count": len(reports)})


@app.route("/api/ml/info")
def ml_info():
    if not ML_AVAILABLE:
        return jsonify({"status": "disabled", "message": "ML dependencies not available"})
    return jsonify(get_model_info())


@app.route("/api/ml/train", methods=["POST"])
def ml_train():
    if not ML_AVAILABLE:
        return jsonify({"error": "ML engine is disabled on this installation"}), 400
    try:
        result = train_models(verbose=False)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    print("=" * 60)
    print("  Secure Laptop Health Score System")
    print("  Starting Flask server on http://0.0.0.0:5000")
    print("=" * 60)

    if ML_AVAILABLE:
        model_dir = Path(__file__).parent / "ml"
        rf_path = model_dir / "rf_classifier.pkl"
        if not rf_path.exists():
            print("[ML] Pre-training models on startup …")
            train_models(verbose=True)
        else:
            print("[ML] Pre-trained models found — ready.")
    else:
        print("[ML] scikit-learn/xgboost not installed — ML features disabled.")

    app.run(host="0.0.0.0", port=5000, debug=False)