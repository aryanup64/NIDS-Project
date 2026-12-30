import subprocess, time
from playwright.sync_api import sync_playwright
s = subprocess.Popen("streamlit run app.py --server.headless true --server.port 8599".split())
try:
    time.sleep(8)
    with sync_playwright() as p:
        b = p.chromium.launch(); g = b.new_page(viewport={"width":1300,"height":1400})
        g.goto("http://localhost:8599"); g.get_by_text("Download alerts").wait_for(timeout=60000); time.sleep(4)
        g.screenshot(path="dashboard.png"); b.close()
finally: s.terminate()
