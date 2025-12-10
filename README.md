# ThreatScope — Static Malware Analysis Engine 🦠

ThreatScope is a compact, offline-first Streamlit application that performs static analysis on Windows PE files (.exe, .dll). It extracts file metadata, section entropy, suspicious imported APIs, printable strings (URLs/IPs), and creates a quick PDF intelligence report suitable for triage in a SOC or malware-research workflow.

> ⚠️ For research and defensive use only. Do not upload files you do not have permission to analyze.

---

## Features
- 🧩 PE header parsing (pefile)
- 🔍 Section-level entropy analysis for packer detection
- 🧠 Heuristic detection of suspicious API imports commonly used by malware
- 🔗 Extracts printable strings — highlights URLs and IPs
- 📈 Simple risk scoring and human-readable remediation notes
- 📄 One-click PDF report export for sharing with stakeholders
- ✅ Streamlit UI with interactive tabs for headers, imports, and string dumps

---

## Quick start (local)

1. **Clone the repo**
```bash
git clone https://github.com/Dx-27/Threatscope.git
cd Threatscope
```

2. **Create & activate virtual environment**
```bash
python -m venv venv
# macOS / Linux
source venv/bin/activate
# Windows (PowerShell)
venv\Scripts\Activate.ps1
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Run the app**
```bash
streamlit run app.py
# or the file name you saved the script as (e.g., threatscope.py)
```

Open the local URL Streamlit prints (usually `http://localhost:8501`) and upload a PE file to analyze.

---

## How it works (brief)
1. Uses `pefile` to parse the PE structure and imports.
2. Reads raw bytes to compute Shannon entropy for the overall file and each section (high entropy often indicates packing/encryption).
3. Scans import table for known suspicious APIs (memory management, process injection, network downloaders, etc.).
4. Extracts printable strings and highlights potential indicators (URLs, IPs).
5. Produces a numbered risk score and short reasons to prioritize triage.

---

## Risk scoring heuristic
- High file entropy (>7.0) → +40 risk (likely packed)
- Suspicious import API count → +10 per API
- Abnormal section count → +20
- Scores capped at 100. Buckets: SAFE / WARNING / CRITICAL

This heuristic is intentionally conservative and educational; refine rules to match your org's threat model.

---

## Security & privacy notes
- The app writes a temporary file during analysis and attempts to delete it. Avoid running on untrusted/shared systems.
- Do not upload sensitive or live malware samples to public/shared environments without proper containment (use isolated VMs or malware labs).
- For heavy analysis, use dedicated sandboxed infrastructure and follow your org's handling procedures.

---

## Limitations
- Static-only: does not execute samples, so runtime behaviors (C2, anti-analysis) are not observable.
- Heuristics can produce false positives; manual review required.
- `pefile` may fail for corrupt or heavily obfuscated binaries.

---

## Extensibility ideas
- Add YARA rule scanning for known families.
- Integrate with VirusTotal or hybrid-analysis APIs (requires API keys and care with TLP).
- Add dynamic sandbox integration (Cuckoo, CAPE) for runtime indicators.
- Export findings to CSV/Elasticsearch for SOC pipelines.

---

## Troubleshooting
- **pefile import errors**: ensure `pefile` is installed in the same virtualenv used to run Streamlit.
- **PDF generation errors**: very large string dumps may cause memory spikes — trim or paginate output.
- **Temp file delete permission**: on Windows the file handle may remain locked if `pefile.PE()` hasn't closed correctly; restart app or ensure file handles are closed.

---

## Requirements
See `requirements.txt` for the exact dependencies. A minimal `requirements.txt` is included.

---

## License
Recommend MIT for research/shareable tooling. Add a `LICENSE` file if you plan to publish.

