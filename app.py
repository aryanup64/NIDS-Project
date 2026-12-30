import joblib, pandas as pd, streamlit as st
st.set_page_config(page_title="AI NIDS", layout="wide")
st.title("AI Network Intrusion Detection System")
m = joblib.load("model.joblib"); F = m["features"]
up = st.file_uploader("Upload a flow CSV (otherwise sample data is shown)", type="csv")
df = pd.read_csv(up) if up else pd.read_csv("dataset.csv").head(500)
missing = [c for c in F if c not in df]
if missing or df.empty:
    st.error(f"CSV is empty or missing columns: {missing}"); st.stop()
df = df.dropna(subset=F)
df["prediction"] = m["rf"].predict(df[F])
df["confidence"] = m["rf"].predict_proba(df[F]).max(axis=1).round(3)
df["anomaly"] = m["iso"].predict(df[F]) == -1
alerts = df[(df.prediction != "Normal") | df.anomaly]
a,b,c = st.columns(3)
a.metric("Flows", len(df)); b.metric("Alerts", len(alerts)); c.metric("Anomalies", int(df.anomaly.sum()))
st.subheader("Traffic by predicted class"); st.bar_chart(df.prediction.value_counts())
st.subheader("Alerts"); st.dataframe(alerts)
st.download_button("Download alerts", alerts.to_csv(index=False), "alerts.csv")
