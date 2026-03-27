import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import sqlite3
from datetime import datetime

# -------------------------------
# Page configuration
st.set_page_config(page_title="OT Cybersecurity Dashboard", layout="wide")

# -------------------------------
# Helper functions for database
def init_db():
    conn = sqlite3.connect('ot_cyber.db')
    c = conn.cursor()
    # Assets table
    c.execute('''CREATE TABLE IF NOT EXISTS assets
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  site TEXT,
                  asset_type TEXT,
                  vendor TEXT,
                  firmware TEXT,
                  network_zone TEXT,
                  criticality TEXT,
                  protocol TEXT,
                  ip_address TEXT,
                  mac_address TEXT,
                  location TEXT,
                  serial_number TEXT,
                  last_seen TEXT,
                  other_properties TEXT,
                  created_at TIMESTAMP)''')
    # Vulnerabilities table with extended fields
    c.execute('''CREATE TABLE IF NOT EXISTS vulnerabilities
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  asset_id INTEGER,
                  cve_id TEXT,
                  cvss_score REAL,
                  exploitability TEXT,
                  patch_availability TEXT,
                  severity TEXT,
                  hostname TEXT,
                  port INTEGER,
                  protocol TEXT,
                  plugin_name TEXT,
                  vulnerability_title TEXT,
                  created_at TIMESTAMP,
                  FOREIGN KEY(asset_id) REFERENCES assets(id))''')
    conn.commit()
    conn.close()

def load_assets():
    conn = sqlite3.connect('ot_cyber.db')
    df = pd.read_sql_query("SELECT * FROM assets", conn)
    conn.close()
    return df

def load_vulnerabilities():
    conn = sqlite3.connect('ot_cyber.db')
    df = pd.read_sql_query("SELECT * FROM vulnerabilities", conn)
    conn.close()
    return df

def save_asset(site, asset_type, vendor, firmware, network_zone, criticality,
               protocol, ip_address, mac_address, location, serial_number, last_seen, other_properties):
    conn = sqlite3.connect('ot_cyber.db')
    c = conn.cursor()
    c.execute("""INSERT INTO assets 
                 (site, asset_type, vendor, firmware, network_zone, criticality,
                  protocol, ip_address, mac_address, location, serial_number, last_seen,
                  other_properties, created_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (site, asset_type, vendor, firmware, network_zone, criticality,
               protocol, ip_address, mac_address, location, serial_number, last_seen,
               other_properties, datetime.now()))
    conn.commit()
    asset_id = c.lastrowid
    conn.close()
    return asset_id

def save_vulnerability(asset_id, cve_id, cvss_score, exploitability, patch_availability,
                       severity, hostname, port, protocol, plugin_name, vulnerability_title):
    conn = sqlite3.connect('ot_cyber.db')
    c = conn.cursor()
    c.execute("""INSERT INTO vulnerabilities 
                 (asset_id, cve_id, cvss_score, exploitability, patch_availability,
                  severity, hostname, port, protocol, plugin_name, vulnerability_title, created_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
              (asset_id, cve_id, cvss_score, exploitability, patch_availability,
               severity, hostname, port, protocol, plugin_name, vulnerability_title, datetime.now()))
    conn.commit()
    conn.close()

def delete_all_assets():
    conn = sqlite3.connect('ot_cyber.db')
    c = conn.cursor()
    c.execute("DELETE FROM assets")
    c.execute("DELETE FROM vulnerabilities")
    conn.commit()
    conn.close()

# -------------------------------
# Initialize database
init_db()

# -------------------------------
# Sidebar navigation
st.sidebar.title("Navigation")
page = st.sidebar.radio("Go to", ["Dashboard", "Assets Management", "Vulnerabilities Management", "Import Data", "Export Data"])

# -------------------------------
# Dashboard (Enhanced)
if page == "Dashboard":
    st.title("OT Cybersecurity Dashboard")
    assets_df = load_assets()
    vuln_df = load_vulnerabilities()

    # Helper to calculate risk score (example: sum of CVSS * criticality weight)
    def calculate_risk_score(assets, vulns):
        if assets.empty or vulns.empty:
            return 0
        criticality_weights = {'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
        assets['weight'] = assets['criticality'].map(criticality_weights).fillna(1)
        merged = pd.merge(vulns, assets, left_on='asset_id', right_on='id', how='inner')
        if merged.empty:
            return 0
        merged['risk'] = merged['cvss_score'] * merged['weight']
        return merged['risk'].sum()

    # Metrics Row
    st.markdown("### Key Metrics")
    col1, col2, col3, col4, col5 = st.columns(5)

    with col1:
        st.metric("Total Assets", len(assets_df), delta=None, help="Total number of OT assets")
    with col2:
        st.metric("Total Vulnerabilities", len(vuln_df), delta=None, help="Total number of reported vulnerabilities")
    with col3:
        avg_cvss = vuln_df['cvss_score'].mean() if not vuln_df.empty else 0
        st.metric("Average CVSS", f"{avg_cvss:.1f}", delta=None, help="Average CVSS score across all vulnerabilities")
    with col4:
        critical_count = len(assets_df[assets_df['criticality'] == 'Critical']) if not assets_df.empty else 0
        st.metric("Critical Assets", critical_count, delta=None, help="Assets marked as Critical")
    with col5:
        risk_score = calculate_risk_score(assets_df, vuln_df)
        st.metric("Risk Score", f"{risk_score:.0f}", delta=None, help="Weighted risk (CVSS × criticality)")

    # Filters
    st.markdown("### Filters")
    filter_col1, filter_col2 = st.columns(2)
    with filter_col1:
        criticality_filter = st.multiselect(
            "Asset Criticality",
            options=assets_df['criticality'].unique() if not assets_df.empty else [],
            default=assets_df['criticality'].unique() if not assets_df.empty else []
        )
    with filter_col2:
        zone_filter = st.multiselect(
            "Network Zone",
            options=assets_df['network_zone'].unique() if not assets_df.empty else [],
            default=assets_df['network_zone'].unique() if not assets_df.empty else []
        )

    # Apply filters
    filtered_assets = assets_df.copy()
    if criticality_filter:
        filtered_assets = filtered_assets[filtered_assets['criticality'].isin(criticality_filter)]
    if zone_filter:
        filtered_assets = filtered_assets[filtered_assets['network_zone'].isin(zone_filter)]

    filtered_vulns = vuln_df.copy()
    if not filtered_assets.empty:
        filtered_vulns = filtered_vulns[filtered_vulns['asset_id'].isin(filtered_assets['id'])]

    if filtered_assets.empty:
        st.warning("No assets match the selected filters.")
    else:
        # First row: two columns (criticality and network zones)
        col_left, col_right = st.columns(2)

        with col_left:
            st.markdown("#### Asset Criticality")
            criticality_counts = filtered_assets['criticality'].value_counts().reset_index()
            criticality_counts.columns = ['Criticality', 'Count']
            fig = px.pie(criticality_counts, values='Count', names='Criticality',
                         title="Distribution by Criticality",
                         color='Criticality',
                         color_discrete_map={'Low': '#2ecc71', 'Medium': '#f39c12', 'High': '#e67e22', 'Critical': '#e74c3c'},
                         hole=0.3)
            fig.update_traces(textposition='inside', textinfo='percent+label')
            st.plotly_chart(fig, use_container_width=True)

        with col_right:
            st.markdown("#### Network Zones")
            zone_counts = filtered_assets['network_zone'].value_counts().reset_index()
            zone_counts.columns = ['Zone', 'Count']
            fig = px.bar(zone_counts, x='Zone', y='Count', title="Assets per Zone",
                         color='Zone', color_discrete_sequence=px.colors.qualitative.Set2)
            st.plotly_chart(fig, use_container_width=True)

        # Second row: three columns (asset types, vendors, protocols)
        col1, col2, col3 = st.columns(3)

        with col1:
            st.markdown("#### Asset Types")
            asset_type_counts = filtered_assets['asset_type'].value_counts().head(10).reset_index()
            asset_type_counts.columns = ['Asset Type', 'Count']
            fig = px.bar(asset_type_counts, x='Asset Type', y='Count', title="Top 10 Asset Types",
                         color='Count', color_continuous_scale='Blues')
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            st.markdown("#### Top Vendors")
            vendor_counts = filtered_assets['vendor'].value_counts().head(10).reset_index()
            vendor_counts.columns = ['Vendor', 'Count']
            fig = px.bar(vendor_counts, x='Vendor', y='Count', title="Top 10 Vendors",
                         color='Count', color_continuous_scale='Greens')
            st.plotly_chart(fig, use_container_width=True)

        with col3:
            st.markdown("#### Communication Protocols")
            protocol_counts = filtered_assets['protocol'].value_counts().head(10).reset_index()
            protocol_counts.columns = ['Protocol', 'Count']
            fig = px.bar(protocol_counts, x='Protocol', y='Count', title="Top 10 Protocols",
                         color='Count', color_continuous_scale='Oranges')
            st.plotly_chart(fig, use_container_width=True)

        # Risk heatmap (if vulnerabilities exist)
        if not filtered_vulns.empty:
            st.markdown("#### Asset Risk Heatmap (Criticality vs. Max CVSS)")
            vuln_agg = filtered_vulns.groupby('asset_id')['cvss_score'].max().reset_index()
            vuln_agg.columns = ['asset_id', 'max_cvss']
            merged = pd.merge(filtered_assets, vuln_agg, left_on='id', right_on='asset_id', how='left')
            merged['max_cvss'] = merged['max_cvss'].fillna(0)
            criticality_order = ['Low', 'Medium', 'High', 'Critical']
            cvss_bins = [0, 3.9, 6.9, 8.9, 10]
            cvss_labels = ['Low (0-3.9)', 'Medium (4-6.9)', 'High (7-8.9)', 'Critical (9-10)']
            merged['cvss_category'] = pd.cut(merged['max_cvss'], bins=cvss_bins, labels=cvss_labels, include_lowest=True)
            heatmap_data = merged.groupby(['criticality', 'cvss_category']).size().unstack(fill_value=0)
            heatmap_data = heatmap_data.reindex(index=criticality_order)
            fig_heat = px.imshow(heatmap_data, text_auto=True, aspect="auto", color_continuous_scale="Reds",
                                 title="Number of Assets by Criticality and Highest CVSS Score")
            st.plotly_chart(fig_heat, use_container_width=True)

        # Vulnerability timeline (if created_at present)
        if not filtered_vulns.empty and 'created_at' in filtered_vulns.columns:
            st.markdown("#### Vulnerability Timeline")
            filtered_vulns['date'] = pd.to_datetime(filtered_vulns['created_at']).dt.date
            timeline = filtered_vulns.groupby('date').size().reset_index(name='count')
            fig = px.line(timeline, x='date', y='count', title="Vulnerabilities Over Time",
                          markers=True, line_shape='spline')
            st.plotly_chart(fig, use_container_width=True)

        # Patch and exploitability
        if not filtered_vulns.empty:
            col_patch, col_exploit = st.columns(2)
            with col_patch:
                st.markdown("#### Patch Availability")
                patch_counts = filtered_vulns['patch_availability'].value_counts().reset_index()
                patch_counts.columns = ['Patch Availability', 'Count']
                fig = px.pie(patch_counts, values='Count', names='Patch Availability',
                             title="Patch Availability Distribution",
                             color_discrete_sequence=px.colors.sequential.RdBu)
                st.plotly_chart(fig, use_container_width=True)
            with col_exploit:
                st.markdown("#### Exploitability")
                exploit_counts = filtered_vulns['exploitability'].value_counts().reset_index()
                exploit_counts.columns = ['Exploitability', 'Count']
                fig = px.pie(exploit_counts, values='Count', names='Exploitability',
                             title="Exploitability Distribution",
                             color_discrete_sequence=px.colors.sequential.Viridis)
                st.plotly_chart(fig, use_container_width=True)

        # Top 10 vulnerabilities by CVSS
        if not filtered_vulns.empty:
            st.markdown("#### Top 10 Vulnerabilities (Highest CVSS)")
            top_vulns = filtered_vulns.nlargest(10, 'cvss_score')[['cve_id', 'cvss_score', 'severity', 'plugin_name']]
            fig = px.bar(top_vulns, x='cve_id', y='cvss_score', color='severity',
                         title="Highest CVSS Vulnerabilities",
                         color_discrete_map={'Info': '#95a5a6', 'Low': '#2ecc71', 'Medium': '#f39c12', 'High': '#e67e22', 'Critical': '#e74c3c'})
            st.plotly_chart(fig, use_container_width=True)

# -------------------------------
# Assets Management
elif page == "Assets Management":
    st.title("Manage OT Assets")
    
    with st.expander("Add New Asset"):
        with st.form("add_asset_form"):
            col1, col2 = st.columns(2)
            with col1:
                site = st.text_input("Site *", help="Required")
                asset_type = st.text_input("Asset Type *", help="Required")
                vendor = st.text_input("Vendor *", help="Required")
                firmware = st.text_input("Firmware Version")
                network_zone = st.text_input("Network Zone")
                criticality = st.selectbox("Criticality", ["Low", "Medium", "High", "Critical"])
                protocol = st.text_input("Protocol *", help="Required")
            with col2:
                ip_address = st.text_input("IP Address")
                mac_address = st.text_input("MAC Address")
                location = st.text_input("Location")
                serial_number = st.text_input("Serial Number")
                last_seen = st.date_input("Last Seen", value=datetime.now().date())
            other_properties = st.text_area("Other Properties (JSON or text)")
            submitted = st.form_submit_button("Add Asset")
            if submitted:
                if site and asset_type and vendor and protocol:
                    asset_id = save_asset(site, asset_type, vendor, firmware, network_zone, criticality,
                                          protocol, ip_address, mac_address, location, serial_number,
                                          last_seen.strftime("%Y-%m-%d"), other_properties)
                    st.success(f"Asset added with ID {asset_id}")
                else:
                    st.error("Site, Asset Type, Vendor and Protocol are required.")
    
    st.subheader("Existing Assets")
    assets_df = load_assets()
    if not assets_df.empty:
        st.dataframe(assets_df)
        if st.button("Delete All Assets"):
            delete_all_assets()
            st.warning("All assets and related vulnerabilities deleted.")
            st.experimental_rerun()
    else:
        st.info("No assets found.")

# -------------------------------
# Vulnerabilities Management
elif page == "Vulnerabilities Management":
    st.title("Manage Vulnerabilities")
    
    assets_df = load_assets()
    if assets_df.empty:
        st.warning("Please add assets before adding vulnerabilities.")
    else:
        with st.expander("Add New Vulnerability"):
            with st.form("add_vuln_form"):
                asset_id = st.selectbox("Select Asset", options=assets_df['id'].tolist(),
                                        format_func=lambda x: f"{x} - {assets_df[assets_df['id']==x]['site'].values[0]} - {assets_df[assets_df['id']==x]['asset_type'].values[0]}")
                cve_id = st.text_input("CVE ID *")
                cvss_score = st.number_input("CVSS Score", min_value=0.0, max_value=10.0, step=0.1)
                exploitability = st.selectbox("Exploitability", ["None", "Proof-of-Concept", "Functional", "High"])
                patch_availability = st.selectbox("Patch Availability", ["Available", "Not Available", "Workaround"])
                severity = st.selectbox("Severity", ["Info", "Low", "Medium", "High", "Critical"])
                hostname = st.text_input("Hostname / IP")
                port = st.number_input("Port", min_value=0, max_value=65535, step=1)
                protocol = st.text_input("Protocol")
                plugin_name = st.text_input("Plugin Name")
                vulnerability_title = st.text_input("Vulnerability Title")
                submitted = st.form_submit_button("Add Vulnerability")
                if submitted and cve_id:
                    save_vulnerability(asset_id, cve_id, cvss_score, exploitability, patch_availability,
                                      severity, hostname, port, protocol, plugin_name, vulnerability_title)
                    st.success("Vulnerability added.")
                elif not cve_id:
                    st.error("CVE ID is required.")
    
    st.subheader("Existing Vulnerabilities")
    vuln_df = load_vulnerabilities()
    if not vuln_df.empty:
        merged = pd.merge(vuln_df, assets_df, left_on='asset_id', right_on='id', how='left')
        st.dataframe(merged)
    else:
        st.info("No vulnerabilities found.")

# -------------------------------
# Import Data
elif page == "Import Data":
    st.title("Import Data from Files")
    st.markdown("""
    ### Standard Template Formats
    Use the following CSV formats. The app will map columns automatically.
    Download the examples below.
    """)
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Assets Template")
        asset_template = pd.DataFrame({
            "site": ["Refinery A", "Refinery A", "Power Plant B"],
            "asset_type": ["PLC", "RTU", "HMI"],
            "vendor": ["Siemens", "Rockwell", "Schneider"],
            "firmware": ["v4.2", "v2.0", "v3.1"],
            "network_zone": ["Level 1", "Level 2", "Level 0"],
            "criticality": ["Critical", "High", "Medium"],
            "protocol": ["Modbus/TCP", "DNP3", "OPC DA"],
            "ip_address": ["192.168.1.10", "10.0.0.5", "172.16.0.20"],
            "mac_address": ["00:1A:2B:3C:4D:5E", "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"],
            "location": ["Main Control Room", "Field Station 3", "Control Room East"],
            "serial_number": ["SN-12345", "SN-67890", "SN-112233"],
            "last_seen": ["2025-03-27", "2025-03-26", "2025-03-27"],
            "other_properties": ["{\"protocol\": \"Modbus\"}", "{\"protocol\": \"DNP3\"}", "{\"touchscreen\": true}"]
        })
        st.dataframe(asset_template)
        csv_asset = asset_template.to_csv(index=False).encode('utf-8')
        st.download_button("Download Assets CSV Template", csv_asset, "assets_template.csv", "text/csv")
    
    with col2:
        st.subheader("Vulnerabilities Template (Nessus/Claroty Style)")
        vuln_template = pd.DataFrame({
            "asset_id": [1, 1, 2, 3],
            "cve_id": ["CVE-2024-12345", "CVE-2024-67890", "CVE-2023-45678", "CVE-2025-0001"],
            "cvss_score": [7.5, 9.0, 4.3, 8.2],
            "exploitability": ["Functional", "High", "Proof-of-Concept", "Functional"],
            "patch_availability": ["Not Available", "Workaround", "Available", "Not Available"],
            "severity": ["High", "Critical", "Medium", "High"],
            "hostname": ["192.168.1.10", "192.168.1.10", "10.0.0.5", "172.16.0.20"],
            "port": [443, 22, 161, 80],
            "protocol": ["tcp", "tcp", "udp", "tcp"],
            "plugin_name": ["SSL/TLS RC4 Cipher Suites Supported", "SSH Weak Algorithms Supported", "SNMP Community String Default", "Open Port Scan"],
            "vulnerability_title": ["RC4 Weak Cipher Support", "SSH Weak Key Exchange", "Default SNMP String", "Port 80 Open"]
        })
        st.dataframe(vuln_template)
        csv_vuln = vuln_template.to_csv(index=False).encode('utf-8')
        st.download_button("Download Vulnerabilities CSV Template", csv_vuln, "vulnerabilities_template.csv", "text/csv")
    
    st.markdown("---")
    
    # File uploaders
    asset_file = st.file_uploader("Upload Assets CSV", type=["csv"])
    vuln_file = st.file_uploader("Upload Vulnerabilities CSV", type=["csv"])
    
    if asset_file is not None:
        try:
            df_asset = pd.read_csv(asset_file)
            required_asset_cols = ['site', 'asset_type', 'vendor', 'protocol']
            missing = [col for col in required_asset_cols if col not in df_asset.columns]
            if missing:
                st.error(f"Missing required columns: {missing}")
            else:
                conn = sqlite3.connect('ot_cyber.db')
                for _, row in df_asset.iterrows():
                    site = row.get('site', '')
                    asset_type = row.get('asset_type', '')
                    vendor = row.get('vendor', '')
                    firmware = row.get('firmware', '')
                    network_zone = row.get('network_zone', '')
                    criticality = row.get('criticality', 'Medium')
                    protocol = row.get('protocol', '')
                    ip_address = row.get('ip_address', '')
                    mac_address = row.get('mac_address', '')
                    location = row.get('location', '')
                    serial_number = row.get('serial_number', '')
                    last_seen = row.get('last_seen', datetime.now().strftime("%Y-%m-%d"))
                    other_properties = row.get('other_properties', '')
                    save_asset(site, asset_type, vendor, firmware, network_zone, criticality,
                               protocol, ip_address, mac_address, location, serial_number, last_seen, other_properties)
                conn.close()
                st.success(f"Imported {len(df_asset)} assets.")
        except Exception as e:
            st.error(f"Error reading asset file: {e}")
    
    if vuln_file is not None:
        try:
            df_vuln = pd.read_csv(vuln_file)
            required_vuln_cols = ['asset_id', 'cve_id', 'cvss_score']
            missing = [col for col in required_vuln_cols if col not in df_vuln.columns]
            if missing:
                st.error(f"Missing required columns: {missing}")
            else:
                conn = sqlite3.connect('ot_cyber.db')
                for _, row in df_vuln.iterrows():
                    asset_id = int(row.get('asset_id', 0))
                    if asset_id == 0:
                        st.warning("Skipping vulnerability with invalid asset_id")
                        continue
                    cve_id = row.get('cve_id', '')
                    cvss_score = float(row.get('cvss_score', 0))
                    exploitability = row.get('exploitability', '')
                    patch_availability = row.get('patch_availability', '')
                    severity = row.get('severity', '')
                    hostname = row.get('hostname', '')
                    port = row.get('port', None)
                    if pd.notna(port):
                        port = int(port)
                    else:
                        port = None
                    protocol = row.get('protocol', '')
                    plugin_name = row.get('plugin_name', '')
                    vulnerability_title = row.get('vulnerability_title', '')
                    save_vulnerability(asset_id, cve_id, cvss_score, exploitability, patch_availability,
                                      severity, hostname, port, protocol, plugin_name, vulnerability_title)
                conn.close()
                st.success(f"Imported {len(df_vuln)} vulnerabilities.")
        except Exception as e:
            st.error(f"Error reading vulnerability file: {e}")

# -------------------------------
# Export Data
elif page == "Export Data":
    st.title("Export Data")
    
    assets_df = load_assets()
    vuln_df = load_vulnerabilities()
    
    if not assets_df.empty:
        csv_assets = assets_df.to_csv(index=False).encode('utf-8')
        st.download_button("Download Assets CSV", csv_assets, "assets_export.csv", "text/csv")
    else:
        st.info("No assets to export.")
    
    if not vuln_df.empty:
        csv_vuln = vuln_df.to_csv(index=False).encode('utf-8')
        st.download_button("Download Vulnerabilities CSV", csv_vuln, "vulnerabilities_export.csv", "text/csv")
    else:
        st.info("No vulnerabilities to export.")
