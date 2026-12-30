# AI NIDS
    pip install -r requirements.txt
    python train.py            # or: python train.py --csv your_labelled_flows.csv
    streamlit run app.py
Wireshark: run Capture on your own lab network, save capture.pcapng, then
`python pcap_to_flows.py capture.pcapng` and upload flows.csv.
The bundled dataset is SYNTHETIC. Real captures may be classified poorly until you retrain on labelled real flows.
