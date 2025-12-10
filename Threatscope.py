# Project: ThreatScope - Static malware Analysis Engine  
import streamlit as st
import pefile
import math
import pandas as pd
import re
import os
import tempfile
from fpdf import FPDF
from datetime import datetime

# --- PAGE CONFIG ---
st.set_page_config(page_title="ThreatScope | Static Analyzer", page_icon="🦠", layout="wide")

# --- CUSTOM CSS ---
st.markdown("""
    <style>
    .stApp { background-color: #0E1117; color: #E0E0E0; }
    .risk-high { color: #FF4B4B; font-weight: bold; border: 1px solid #FF4B4B; padding: 5px; border-radius: 5px; }
    .risk-low { color: #00FF00; font-weight: bold; border: 1px solid #00FF00; padding: 5px; border-radius: 5px; }
    .section-box { background-color: #262730; padding: 15px; border-radius: 10px; margin-bottom: 10px; }
    </style>
""", unsafe_allow_html=True)

# --- ANALYSIS ENGINE ---

def calculate_entropy(data):
    """Calculates Shannon Entropy to detect packed/encrypted files."""
    if not data:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(x)) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def get_suspicious_imports(pe):
    """Checks for API calls commonly used by malware."""
    suspicious_apis = [
        "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", 
        "ShellExecute", "URLDownloadToFile", "GetProcAddress", 
        "SetWindowsHookEx", "RegSetValue", "InternetOpen"
    ]
    found_suspicious = []
    
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    func_name = imp.name.decode('utf-8', 'ignore')
                    for bad_api in suspicious_apis:
                        if bad_api.lower() in func_name.lower():
                            found_suspicious.append(func_name)
    return list(set(found_suspicious))

def extract_strings(data, min_length=4):
    """Extracts printable strings (URLs, IPs, File paths)."""
    chars = r"A-Za-z0-9/\-:.,_$%"
    regexp = f"[{chars}]{{{min_length},}}"
    pattern = re.compile(regexp.encode())
    return [match.group().decode('utf-8', 'ignore') for match in pattern.finditer(data)]

def analyze_file(file_path):
    """Core function to parse the PE file."""
    pe = None
    try:
        # Load the PE file
        pe = pefile.PE(file_path)
        
        # Read raw data for entropy/strings
        with open(file_path, 'rb') as f:
            data = f.read()
        
        # 1. Basic Info
        file_size = len(data)
        entropy = calculate_entropy(data)
        
        # 2. Sections Analysis (Check for packing)
        sections = []
        for section in pe.sections:
            sec_name = section.Name.decode('utf-8', 'ignore').strip('\x00')
            sec_entropy = calculate_entropy(section.get_data())
            sections.append({"Name": sec_name, "Entropy": round(sec_entropy, 2), "Size": section.SizeOfRawData})
            
        # 3. Imports Analysis
        suspicious = get_suspicious_imports(pe)
        
        # 4. Strings Analysis
        strings = extract_strings(data)
        urls = [s for s in strings if "http" in s or "www" in s]
        ips = [s for s in strings if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", s)]
        
        # 5. Risk Scoring
        risk_score = 0
        risk_reasons = []
        
        if entropy > 7.0:
            risk_score += 40
            risk_reasons.append("High System Entropy (Likely Packed/Encrypted)")
            
        if len(suspicious) > 0:
            risk_score += 10 * len(suspicious)
            risk_reasons.append(f"Contains {len(suspicious)} Suspicious API Calls")
            
        if len(sections) < 2:
            risk_score += 20
            risk_reasons.append("Abnormal Section Count (Possible Packer)")

        if risk_score > 100: risk_score = 100

        # Grab Header info before closing
        entry_point = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        compile_time = datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp).strftime('%Y-%m-%d %H:%M:%S')

        # IMPORTANT: Close the PE file handle to release the lock!
        pe.close()

        return {
            "status": "Success",
            "entropy": round(entropy, 2),
            "sections": sections,
            "suspicious_apis": suspicious,
            "urls": urls[:10], # Limit to 10
            "ips": ips,
            "risk_score": risk_score,
            "risk_reasons": risk_reasons,
            "entry_point": entry_point,
            "compile_time": compile_time,
            "strings": strings # Pass full strings for display
        }
        
    except Exception as e:
        if pe:
            pe.close() # Ensure close on error too
        return {"status": "Error", "message": str(e)}

# --- PDF GENERATOR ---
def generate_report(filename, res):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt=f"Malware Analysis Report: {filename}", ln=True, align='C')
    
    pdf.set_font("Arial", size=10)
    pdf.ln(10)
    
    # Risk Section
    pdf.set_font("Arial", 'B', 12)
    score_lbl = "CRITICAL" if res['risk_score'] > 70 else "WARNING" if res['risk_score'] > 30 else "SAFE"
    pdf.cell(200, 10, txt=f"Risk Level: {score_lbl} (Score: {res['risk_score']}/100)", ln=True)
    
    pdf.set_font("Arial", size=10)
    for reason in res['risk_reasons']:
        pdf.cell(200, 6, txt=f"- {reason}", ln=True)
        
    pdf.ln(5)
    
    # Technical Details
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(200, 10, txt="Technical Intelligence", ln=True)
    pdf.set_font("Arial", size=10)
    pdf.cell(200, 6, txt=f"Compile Time: {res['compile_time']}", ln=True)
    pdf.cell(200, 6, txt=f"Entry Point: {res['entry_point']}", ln=True)
    pdf.cell(200, 6, txt=f"File Entropy: {res['entropy']} (Normal < 6.5)", ln=True)
    
    # Suspicious APIs
    if res['suspicious_apis']:
        pdf.ln(5)
        pdf.set_font("Arial", 'B', 12)
        pdf.cell(200, 10, txt="Suspicious Capabilities (APIs)", ln=True)
        pdf.set_font("Arial", size=10)
        for api in res['suspicious_apis']:
            pdf.cell(200, 6, txt=f"[!] {api}", ln=True)

    pdf.output("Malware_Report.pdf")
    return "Malware_Report.pdf"

# --- MAIN UI ---
def main():
    col1, col2 = st.columns([0.8, 0.2])
    with col1:
        st.title("🦠 MalwareInsight")
        st.markdown("**Static Analysis & Heuristic Engine**")
    with col2:
        st.write("") 

    uploaded_file = st.file_uploader("Upload Executable (.exe, .dll) for Analysis", type=["exe", "dll"])

    if uploaded_file is not None:
        # Save temp file
        # 'delete=False' allows us to reopen it, but we MUST delete it manually later
        with tempfile.NamedTemporaryFile(delete=False, suffix=".exe") as tmp:
            tmp.write(uploaded_file.getvalue())
            tmp_path = tmp.name
        
        # Perform Analysis
        with st.spinner("Deconstructing PE Header & Analyzing Code..."):
            results = analyze_file(tmp_path)
            
        # Cleanup: Now that analyze_file has definitely closed the handle, we can delete
        try:
            os.unlink(tmp_path) 
        except PermissionError:
            st.warning("Could not delete temp file (file still locked), but analysis completed.")

        if results["status"] == "Error":
            st.error(f"Analysis Failed: {results['message']}")
        else:
            # --- DASHBOARD ---
            
            # 1. RISK SCORE CARD
            score = results['risk_score']
            color = "#FF4B4B" if score > 70 else "#FFA500" if score > 30 else "#00FF00"
            
            st.markdown(f"""
                <div style="background-color: #1E1E1E; padding: 20px; border-radius: 10px; border-left: 10px solid {color};">
                    <h2 style="margin:0; color: {color};">RISK SCORE: {score}/100</h2>
                    <p style="margin:0;">{'Likely MALICIOUS' if score > 70 else 'SUSPICIOUS' if score > 30 else 'Likely BENIGN'}</p>
                </div>
            """, unsafe_allow_html=True)
            
            st.write("### 🚩 Risk Indicators")
            if results['risk_reasons']:
                for r in results['risk_reasons']:
                    st.error(r)
            else:
                st.success("No obvious heuristic indicators found.")

            st.divider()

            # 2. TABS FOR DETAILS
            tab1, tab2, tab3 = st.tabs(["🧩 PE Headers", "⚠️ Imports (APIs)", "📝 Extracted Strings"])
            
            with tab1:
                c1, c2, c3 = st.columns(3)
                c1.metric("Entropy", results['entropy'], help="High entropy (>7) usually means packed/malware.")
                c2.metric("Entry Point", results['entry_point'])
                c3.metric("Compile Time", results['compile_time'])
                
                st.subheader("Section Analysis")
                df = pd.DataFrame(results['sections'])
                st.dataframe(df, use_container_width=True)

            with tab2:
                st.write("Suspicious API calls detected in Import Table:")
                if results['suspicious_apis']:
                    for api in results['suspicious_apis']:
                        st.markdown(f"- 🔴 **{api}**")
                else:
                    st.info("No common malware API calls found.")
            
            with tab3:
                st.subheader("Network Indicators (URLs/IPs)")
                if results['urls']:
                    st.write(results['urls'])
                else:
                    st.write("No URLs found.")
                    
                st.subheader("Other Strings (Preview)")
                st.text_area("Strings Dump", value="\n".join(results.get('strings', [])[:500]), height=200)

            # 3. REPORT
            st.divider()
            if st.button("📄 Generate PDF Intelligence Report"):
                report = generate_report(uploaded_file.name, results)
                with open(report, "rb") as f:
                    st.download_button("Download Report", f, "Analysis_Report.pdf")

if __name__ == "__main__":
    main()