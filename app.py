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
        # Create weight mapping
        criticality_weights = {'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
        assets['weight'] = assets['criticality'].map(criticality_weights).fillna(1)
        # Merge assets with vulns
        merged = pd.merge(vulns, assets, left_on='asset_id', right_on='id', how='inner')
        if merged.empty:
            return 0
        # Weighted risk: cvss_score * weight
        merged['risk'] = merged['cvss_score'] * merged['weight']
        return merged['risk'].sum()

    # Metrics Row with custom styling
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

    # Filter section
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

    # Apply filters to assets
    filtered_assets = assets_df.copy()
    if criticality_filter:
        filtered_assets = filtered_assets[filtered_assets['criticality'].isin(criticality_filter)]
    if zone_filter:
        filtered_assets = filtered_assets[filtered_assets['network_zone'].isin(zone_filter)]

    # Filter vulnerabilities based on filtered assets
    filtered_vulns = vuln_df.copy()
    if not filtered_assets.empty:
        filtered_vulns = filtered_vulns[filtered_vulns['asset_id'].isin(filtered_assets['id'])]

    # Display message if no data after filters
    if filtered_assets.empty:
        st.warning("No assets match the selected filters.")
    else:
        # Layout: two columns for first row of charts
        col_left, col_right = st.columns(2)

        with col_left:
            st.markdown("#### Asset Criticality")
            if not filtered_assets.empty:
                criticality_counts = filtered_assets['criticality'].value_counts().reset_index()
                criticality_counts.columns = ['Criticality', 'Count']
                fig = px.pie(criticality_counts, values='Count', names='Criticality', 
                             title="Distribution by Criticality",
                             color='Criticality',
                             color_discrete_map={'Low': '#2ecc71', 'Medium': '#f39c12', 'High': '#e67e22', 'Critical': '#e74c3c'},
                             hole=0.3)
                fig.update_traces(textposition='inside', textinfo='percent+label')
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No asset data after filters.")

        with col_right:
            st.markdown("#### Network Zones")
            if not filtered_assets.empty:
                zone_counts = filtered_assets['network_zone'].value_counts().reset_index()
                zone_counts.columns = ['Zone', 'Count']
                fig = px.bar(zone_counts, x='Zone', y='Count', title="Assets per Zone",
                             color='Zone', color_discrete_sequence=px.colors.qualitative.Set2)
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No asset data after filters.")

        # Second row: three columns
        col1, col2, col3 = st.columns(3)

        with col1:
            st.markdown("#### Asset Types")
            if not filtered_assets.empty:
                asset_type_counts = filtered_assets['asset_type'].value_counts().head(10).reset_index()
                asset_type_counts.columns = ['Asset Type', 'Count']
                fig = px.bar(asset_type_counts, x='Asset Type', y='Count', title="Top 10 Asset Types",
                             color='Count', color_continuous_scale='Blues')
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No data")

        with col2:
            st.markdown("#### Top Vendors")
            if not filtered_assets.empty:
                vendor_counts = filtered_assets['vendor'].value_counts().head(10).reset_index()
                vendor_counts.columns = ['Vendor', 'Count']
                fig = px.bar(vendor_counts, x='Vendor', y='Count', title="Top 10 Vendors",
                             color='Count', color_continuous_scale='Greens')
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No data")

        with col3:
            st.markdown("#### Communication Protocols")
            if not filtered_assets.empty:
                protocol_counts = filtered_assets['protocol'].value_counts().head(10).reset_index()
                protocol_counts.columns = ['Protocol', 'Count']
                fig = px.bar(protocol_counts, x='Protocol', y='Count', title="Top 10 Protocols",
                             color='Count', color_continuous_scale='Oranges')
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No data")

        # Combined Risk Heatmap (if both assets and vulns exist)
        if not filtered_assets.empty and not filtered_vulns.empty:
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

        # Vulnerability timeline (if created_at exists)
        if not filtered_vulns.empty and 'created_at' in filtered_vulns.columns:
            st.markdown("#### Vulnerability Timeline")
            # Convert created_at to date if it's datetime
            filtered_vulns['date'] = pd.to_datetime(filtered_vulns['created_at']).dt.date
            timeline = filtered_vulns.groupby('date').size().reset_index(name='count')
            fig = px.line(timeline, x='date', y='count', title="Vulnerabilities Over Time",
                          markers=True, line_shape='spline')
            st.plotly_chart(fig, use_container_width=True)

        # Patch availability and exploitability (if vulns exist)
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
