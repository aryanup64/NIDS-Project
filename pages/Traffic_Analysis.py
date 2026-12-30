import os, subprocess, sys, tempfile
import joblib, pandas as pd, streamlit as st
from scapy.all import PcapReader, IP, TCP, UDP, ICMP

st.title("Network Traffic Analysis")
up = st.file_uploader("Upload a Wireshark capture", type=["pcap","pcapng"])
if not up: st.info("Save a capture in Wireshark, then upload it here."); st.stop()
root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, "c.pcap")
    open(path,"wb").write(up.getvalue())
    rows = []
    for p in PcapReader(path):
        if IP not in p: continue
        proto = "TCP" if TCP in p else "UDP" if UDP in p else "ICMP" if ICMP in p else "Other"
        port = p[TCP].dport if TCP in p else p[UDP].dport if UDP in p else None
        rows.append((float(p.time), p[IP].src, p[IP].dst, proto, port, len(p)))
    if not rows: st.error("No IPv4 packets found"); st.stop()
    d = pd.DataFrame(rows, columns=["time","src","dst","protocol","port","bytes"])
    r = subprocess.run([sys.executable, os.path.join(root,"pcap_to_flows.py"), path], cwd=tmp, capture_output=True)
    flows = pd.read_csv(os.path.join(tmp,"flows.csv")) if r.returncode == 0 else None

a,b,c = st.columns(3)
a.metric("IPv4 packets", len(d)); b.metric("KB", round(d.bytes.sum()/1024,1)); c.metric("Source IPs", d.src.nunique())
st.subheader("Bytes per second")
sec = (d.time-d.time.min()).astype(int)
st.line_chart(d.groupby(sec).bytes.sum().reindex(range(sec.max()+1), fill_value=0))
st.subheader("Protocols"); st.bar_chart(d.protocol.value_counts())
st.subheader("Top sources by bytes"); st.bar_chart(d.groupby("src").bytes.sum().nlargest(10))
st.subheader("Top destination ports (packets)"); st.dataframe(d.port.dropna().astype(int).value_counts().head(10))
if flows is not None:
    m = joblib.load(os.path.join(root,"model.joblib"))
    flows["prediction"] = m["rf"].predict(flows[m["features"]])
    flows["anomaly"] = m["iso"].predict(flows[m["features"]]) == -1
    st.subheader("Flow classification (model trained on synthetic data)"); st.dataframe(flows)
