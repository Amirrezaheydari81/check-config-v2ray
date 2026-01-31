import requests, re, socket, time, json, threading
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask import Flask, jsonify, render_template_string

# ================== تنظیمات ==================

RAW_URLS = [
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/Firmfox/Proxify/refs/heads/main/v2ray_configs/seperated_by_protocol/vless.txt",
    "https://github.com/Epodonios/v2ray-configs/raw/refs/heads/main/All_Configs_Sub.txt",
]

MAX_LATENCY = 1200
TIMEOUT = 3
THREADS = 40
CHECK_INTERVAL = 3600

GOOD_FILE = "good_configs.txt"
STATUS_FILE = "status.json"

# ============================================

app = Flask(__name__)
lock = threading.Lock()

status = {
    "scanned": 0,
    "total": 0,
    "finished": False
}

HTML = """
<!DOCTYPE html>
<html lang="fa">
<head>
<meta charset="UTF-8">
<title>V2Ray Scanner</title>
<style>
body{background:#020617;color:#e5e7eb;font-family:sans-serif;padding:30px}
.progress{background:#1e293b;border-radius:8px;overflow:hidden}
.bar{height:26px;background:#22c55e;width:0%;transition:.2s}
textarea{width:100%;height:320px;background:#020617;color:#22c55e;margin-top:20px}
</style>
</head>
<body>

<h2>🚀 V2Ray Auto Scanner</h2>
<p id="txt">در حال شروع...</p>

<div class="progress"><div class="bar" id="bar"></div></div>

<textarea id="out" readonly></textarea><br>
<button onclick="copy()">📋 کپی کل</button>

<script>
async function tick(){
 let s=await (await fetch("/status")).json();
 document.getElementById("txt").innerText=`اسکن: ${s.scanned} / ${s.total}`;
 document.getElementById("bar").style.width =
   (s.total? (s.scanned/s.total)*100:0)+"%";
 let t=await fetch("/result"); document.getElementById("out").value=await t.text();
}
function copy(){out.select();document.execCommand("copy");alert("کپی شد ✅")}
setInterval(tick,1000);
</script>

</body></html>
"""

# ================== Scanner ==================

def download(url):
    try:
        return requests.get(url, timeout=10).text
    except:
        return ""

def extract_links(text):
    return re.findall(r"(?:vmess|vless|trojan)://[^\s\"'<>()]+", text)

def get_host_port(link):
    if link.startswith("vmess://"):
        return None, None
    try:
        u = urlparse(link)
        return u.hostname, u.port or 443
    except:
        return None, None

def tcp_ping(host, port):
    try:
        s = socket.socket()
        s.settimeout(TIMEOUT)
        t = time.time()
        s.connect((host, port))
        s.close()
        return int((time.time() - t) * 1000)
    except:
        return None

def scan_one(link):
    host, port = get_host_port(link)
    latency = None
    if host:
        latency = tcp_ping(host, port)

    with lock:
        status["scanned"] += 1
        save_status()

        if latency and latency <= MAX_LATENCY:
            with open(GOOD_FILE, "a", encoding="utf-8") as f:
                f.write(link + "\n")

def save_status():
    with open(STATUS_FILE, "w") as f:
        json.dump(status, f)

def scanner_loop():
    global status
    while True:
        open(GOOD_FILE, "w").close()
        all_links = set()

        for url in RAW_URLS:
            all_links.update(extract_links(download(url)))

        status = {"scanned": 0, "total": len(all_links), "finished": False}
        save_status()

        with ThreadPoolExecutor(max_workers=THREADS) as ex:
            futures = [ex.submit(scan_one, l) for l in all_links]
            for _ in as_completed(futures):
                pass

        status["finished"] = True
        save_status()
        time.sleep(CHECK_INTERVAL)

# ================== UI ==================

@app.route("/")
def index(): return render_template_string(HTML)

@app.route("/status")
def st(): return jsonify(status)

@app.route("/result")
def res():
    try: return open(GOOD_FILE, encoding="utf-8").read()
    except: return ""

# ================== Start ==================

if __name__ == "__main__":
    threading.Thread(target=scanner_loop, daemon=True).start()
    app.run(host="0.0.0.0", port=8080)