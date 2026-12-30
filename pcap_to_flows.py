"""Usage: python pcap_to_flows.py capture.pcapng  ->  flows.csv"""
import sys, pandas as pd
from scapy.all import PcapReader, IP, TCP, UDP
rows = []
for p in PcapReader(sys.argv[1]):
    l4 = TCP if TCP in p else UDP if UDP in p else None
    if IP not in p or l4 is None: continue
    a, b = (p[IP].src, p[l4].sport), (p[IP].dst, p[l4].dport)
    key = (l4.__name__,) + tuple(sorted([a,b]))
    syn = int(l4 is TCP and bool(int(p[TCP].flags) & 2))
    rows.append((key, a[0], b[0], b[1], float(p.time), len(p), syn))
if not rows: sys.exit("No IPv4 TCP/UDP packets found")
d = pd.DataFrame(rows, columns=["key","src","dst","dport","t","size","syn"])
f = d.groupby("key").agg(src=("src","first"), dst=("dst","first"), start=("t","min"), end=("t","max"),
    packets=("size","size"), bytes=("size","sum"), mean_size=("size","mean"), syn_ratio=("syn","mean"))
f["duration"] = (f.end-f.start).clip(lower=.001)
f["pkts_per_s"] = f.packets/f.duration
# ports the flow initiator contacted on that host, over the whole capture
ports = f.reset_index()[["src","dst"]]
first = d.groupby("key").dport.first()
f["dport"] = first
f["dst_ports"] = f.groupby(["src","dst"]).dport.transform("nunique")
f.to_csv("flows.csv", index=False); print(len(f), "flows written to flows.csv")
