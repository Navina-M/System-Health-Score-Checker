# Secure Laptop Health Score System Using Machine Learning

A full-stack cybersecurity monitoring platform that analyses a laptop's security posture and generates an intelligent security health score between 0 and 100.

## Features

| Module | Description |
|--------|-------------|
| Security Monitor | Firewall, antivirus, processes, open ports, network, USB, updates |
| Risk Assessment | Weighted scoring engine with Low / Medium / High / Critical classification |
| Machine Learning | Random Forest (classifier) + XGBoost (regressor) ensemble |
| Dashboard | Dark cybersecurity UI with real-time charts and tables |
| PDF Reports | Professional audit reports with ReportLab |
| Data Storage | JSON file-based persistence (no database required) |

## Stack

- **Backend**: Python 3.10+ · Flask 3 · Flask-CORS
- **ML**: scikit-learn · XGBoost · NumPy · pandas · joblib
- **System**: psutil · watchdog · python-nmap
- **PDF**: ReportLab
- **Frontend**: Bootstrap 5 · Chart.js 4 · Font Awesome 6

## Quick Start

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Pre-train the ML models (optional — auto-trains on first scan)
python ml/train_model.py

# 4. Start the server
python app.py
```

Open your browser at: **http://localhost:5000**

## Project Structure

```
secure-laptop-health-score/
├── app.py                     # Flask application & API routes
├── requirements.txt
├── modules/
│   ├── security_monitor.py    # OS-level security checks
│   ├── risk_assessment.py     # Score calculation & recommendations
│   ├── ml_module.py           # RF + XGBoost training & inference
│   ├── report_generator.py    # PDF report generation
│   └── data_store.py          # JSON file persistence
├── templates/
│   └── index.html             # Single-page dashboard
├── static/
│   ├── css/style.css          # Cybersecurity dark theme
│   └── js/dashboard.js        # Frontend logic & Chart.js
├── ml/
│   ├── train_model.py         # Standalone training script
│   ├── rf_classifier.pkl      # Saved RF model (after training)
│   ├── xgb_regressor.pkl      # Saved XGBoost model
│   ├── label_encoder.pkl      # Label encoder
│   └── model_meta.json        # Training metadata & feature importances
├── data/
│   ├── scans.json             # Scan history
│   └── reports.json           # Report index
└── reports/                   # Generated PDF files
```

## API Endpoints

| Method | Route | Description |
|--------|-------|-------------|
| POST | `/api/scan` | Run a full security scan |
| GET | `/api/scans` | List scan history |
| GET | `/api/scans/<id>` | Get specific scan |
| GET | `/api/history` | Score trend data |
| GET | `/api/statistics` | Aggregate statistics |
| POST | `/api/report/generate/<id>` | Generate PDF report |
| GET | `/api/report/download/<filename>` | Download PDF |
| GET | `/api/ml/info` | ML model metadata |
| POST | `/api/ml/train` | Re-train models |
| GET | `/api/health` | Health check |

## Security Score Algorithm

```
Score = 100 − Σ(penalty_i)

Firewall OFF        → −25 pts
Antivirus not found → −20 pts
Suspicious process  → −5 pts each (max −15)
Suspicious port     → −8 pts each (max −15)
Too many open ports → −1.5 pts each (max −10)
Suspicious network  → −5 pts each (max −10)
Pending updates     → −1.5 pts each (max −10)
USB devices         → −1 pt each (max −5)
```

| Score | Risk Level |
|-------|------------|
| 75–100 | 🟢 Low |
| 55–74  | 🟡 Medium |
| 30–54  | 🟠 High |
| 0–29   | 🔴 Critical |

## Machine Learning

- **Classifier**: Random Forest (200 trees) — predicts risk category (Low/Medium/High/Critical)
- **Regressor**: XGBoost (300 estimators) — predicts numeric security score
- **Training data**: 5 000 synthetic samples generated from realistic security distributions
- **Features**: 12 security feature dimensions
- **Anomaly detection**: Euclidean distance from a "normal" security profile

## Platform Support

| Feature | Linux | macOS | Windows |
|---------|-------|-------|---------|
| Firewall check | ✓ ufw / iptables | ✓ pf | ✓ netsh |
| Antivirus detection | ✓ process scan | ✓ process scan | ✓ Defender API |
| Process listing | ✓ | ✓ | ✓ |
| Port scan | ✓ | ✓ | ✓ |
| Network connections | ✓ | ✓ | ✓ |
| USB devices | ✓ lsusb | ✓ system_profiler | ✓ WMI |
| Update status | ✓ apt/yum | ✓ softwareupdate | ✓ WUA |

## Notes

- Some security checks require elevated privileges (root/Administrator) for full accuracy.
- The ML models are trained on synthetic data for demonstration; replace with real scan logs for production accuracy.
- PDF generation requires `reportlab` (included in requirements).
- No external database is required — all data is stored in JSON files inside the `data/` directory.

## License

This project is developed for educational and academic purposes as a final-year cybersecurity and machine learning project.
