from pptx import Presentation
from pptx.util import Inches as I
P = Presentation(); rep = open("metrics.txt").read()
def slide(title, lines=(), img=None):
    s = P.slides.add_slide(P.slide_layouts[1 if lines else 5]); s.shapes.title.text = title
    if lines: s.placeholders[1].text = "\n".join(lines)
    if img: s.shapes.add_picture(img, I(2), I(1.7), height=I(5.3))
slide("AI-Based Network Intrusion Detection", ["Random Forest + Isolation Forest","Streamlit dashboard","Trained and tested on synthetic data"])
slide("Problem and objective", ["Signature tools mainly match known patterns","Classify DoS, port scan and brute-force flows","Flag unusual traffic as anomalies"])
slide("Architecture", ["Wireshark capture","Flow feature extraction","Classifier and anomaly detector","Dashboard alerts"])
slide("Results (synthetic data)", ["Accuracy 93.0%, macro F1 0.889","Brute force is weakest: precision 0.56, recall 0.72","Isolation Forest: 66.7% of attacks found, 2.1% false positives"])
slide("Confusion matrix", img="confusion_matrix.png")
if __import__("os").path.exists("dashboard.png"): slide("Dashboard", img="dashboard.png")
slide("Limitations and future work", ["Synthetic data does not show real-world performance","Retrain on CIC-IDS2017 or lab captures","Add live capture and SHAP explanations"])
P.save("NIDS_presentation.pptx")
