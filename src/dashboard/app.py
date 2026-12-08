import streamlit as st
import pandas as pd
import time

st.set_page_config(page_title="PyGuard NGFW Dashboard", layout="wide")
st.title("🛡️ PyGuard-NGFW: Real-Time Threat & SOC Monitor")

placeholder = st.empty()

while True:
    try:
        df = pd.read_csv("firewall.log")
        with placeholder.container():
            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Total Blocked Packets", len(df))
            col2.metric("Unique Attacking IPs", df["Source_IP"].nunique())
            col3.metric("IPS Auto-Bans", len(df[df["Action"] == "AUTO-BAN"]))
            col4.metric("DPI Payload Drops", len(df[df["Action"] == "DROP-DPI"]))

            st.subheader("Threat Classification Breakdown")
            st.bar_chart(df["Reason"].value_counts())

            st.subheader("Live Security Event Logs")
            st.dataframe(df.tail(15), use_container_width=True)
    except Exception:
        st.info("Waiting for firewall logs to generate...")
    time.sleep(2)
