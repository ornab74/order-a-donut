
import os
import sys
import time
import json
import shutil
import hashlib
import asyncio
import threading
import httpx
import aiosqlite
import getpass
import math
import random
import re
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from typing import Optional, List, Tuple, Callable, Dict
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from llama_cpp import Llama
import psutil
import pennylane as qml
from pennylane import numpy as pnp
from huggingface_hub import HfApi, snapshot_download
from langchain.agents import initialize_agent, AgentType
from langchain.tools import Tool
from langchain.llms import LlamaCpp
from weaviate import Client, Config
import weaviate

try:
    import psutil
except Exception:
    psutil = None
try:
    import pennylane as qml
    from pennylane import numpy as pnp
except Exception:
    qml = None
    pnp = None

MODEL_REPO = "https://huggingface.co/meta-llama/Meta-Llama-3-8B-Instruct/resolve/main/"
MODEL_FILE = "llama-3-8b-instruct.gguf"
MODELS_DIR = Path("models")
MODEL_PATH = MODELS_DIR / MODEL_FILE
ENCRYPTED_MODEL = MODEL_PATH.with_suffix(MODEL_PATH.suffix + ".aes")
DB_PATH = Path("chat_history.db.aes")
KEY_PATH = Path(".enc_key")
EXPECTED_HASH = "YOUR_EXPECTED_HASH_FOR_LLAMA_3_8B"  # Replace with actual hash
MODELS_DIR.mkdir(parents=True, exist_ok=True)
WEAVIATE_URL = "http://localhost:8080"  # Replace with your Weaviate instance URL

CSI = "\x1b["
def clear_screen(): sys.stdout.write(CSI + "2J" + CSI + "H")
def show_cursor(): sys.stdout.write(CSI + "?25h")
def color(text, fg=None, bold=False):
    codes=[]
    if fg: codes.append(str(fg))
    if bold: codes.append('1')
    if not codes: return text
    return f"\x1b[{';'.join(codes)}m{text}\x1b[0m"
def boxed(title: str, lines: List[str], width: int = 72):
    top = "┌" + "─"*(width-2) + "┐"
    bot = "└" + "─"*(width-2) + "┘"
    title_line = f"│ {color(title, fg=36, bold=True):{width-4}} │"
    body=[]
    for l in lines:
        if len(l) > width-4:
            chunks = [l[i:i+width-4] for i in range(0,len(l),width-4)]
        else:
            chunks=[l]
        for c in chunks:
            body.append(f"│ {c:{width-4}} │")
    return "\n".join([top, title_line] + body + [bot])

def getch():
    try:
        import tty, termios
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            ch = os.read(fd, 3)
            return ch
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    except (ImportError, AttributeError, OSError):
        s = input()
        return s[0].encode() if s else b''

def read_menu_choice(num_items:int, prompt="Use ↑↓ arrows or number, Enter to select: ")->int:
    print(prompt)
    try:
        idx = 0
        while True:
            ch = getch()
            if not ch: continue
            if ch == b'\x1b[A' or ch == b'\x1b\x00A':
                idx = (idx - 1) % num_items
            elif ch == b'\x1b[B' or ch == b'\x1b\x00B':
                idx = (idx + 1) % num_items
            elif ch in (b'\r', b'\n', b'\x0d'):
                return idx
            else:
                try:
                    s = ch.decode(errors='ignore')
                    if s.strip().isdigit():
                        n = int(s.strip())
                        if 1 <= n <= num_items:
                            return n-1
                except Exception:
                    pass
            sys.stdout.write(f"\rSelected: {idx+1}/{num_items} ")
            sys.stdout.flush()
    except Exception:
        while True:
            s = input("Enter number: ").strip()
            if s.isdigit():
                n = int(s)
                if 1 <= n <= num_items:
                    return n-1

def aes_encrypt(data: bytes, key: bytes) -> bytes:
    aes = AESGCM(key)
    nonce = os.urandom(12)
    return nonce + aes.encrypt(nonce, data, None)

def aes_decrypt(data: bytes, key: bytes) -> bytes:
    aes = AESGCM(key)
    nonce, ct = data[:12], data[12:]
    return aes.decrypt(nonce, ct, None)

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def get_or_create_key() -> bytes:
    if KEY_PATH.exists():
        d = KEY_PATH.read_bytes()
        if len(d) >= 48: return d[16:48]
        return d[:32]
    key = AESGCM.generate_key(256)
    KEY_PATH.write_bytes(key)
    print(f"🔑 New random key generated and saved to {KEY_PATH}")
    return key

def derive_key_from_passphrase(pw:str, salt:Optional[bytes]=None) -> Tuple[bytes, bytes]:
    if salt is None: salt = os.urandom(16)
    kdf_der = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    derived = kdf_der.derive(pw.encode("utf-8"))
    return salt, derived

def ensure_key_interactive() -> bytes:
    if KEY_PATH.exists():
        data = KEY_PATH.read_bytes()
        if len(data) >= 48: return data[16:48]
        if len(data) >= 32: return data[:32]
    print("Key not found. Create new key:")
    print("  1) Generate random key (saved raw)")
    print("  2) Derive from passphrase (salt+derived saved)")
    opt = input("Choose (1/2): ").strip()
    if opt == "2":
        pw = getpass.getpass("Enter passphrase: ")
        pw2 = getpass.getpass("Confirm: ")
        if pw != pw2:
            print("Passphrases mismatch. Aborting.")
            sys.exit(1)
        salt, key = derive_key_from_passphrase(pw)
        KEY_PATH.write_bytes(salt + key)
        print(f"Saved salt+derived key to {KEY_PATH}")
        return key
    else:
        key = AESGCM.generate_key(256)
        KEY_PATH.write_bytes(key)
        print(f"Saved random key to {KEY_PATH}")
        return key

def download_model_httpx(url: str, dest: Path, show_progress=True, timeout=None, expected_sha: Optional[str]=None):
    print(f"⬇️  Downloading model from {url}\nTo: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with httpx.stream("GET", url, follow_redirects=True, timeout=timeout) as r:
        r.raise_for_status()
        total = int(r.headers.get("Content-Length") or 0)
        done = 0
        h = hashlib.sha256()
        with dest.open("wb") as f:
            for chunk in r.iter_bytes(chunk_size=8192):
                if not chunk: break
                f.write(chunk)
                h.update(chunk)
                done += len(chunk)
                if total and show_progress:
                    pct = done / total * 100
                    bar = int(pct // 2)
                    sys.stdout.write(f"\r[{('#'*bar).ljust(50)}] {pct:5.1f}% ({done//1024}KB/{total//1024}KB)")
                    sys.stdout.flush()
    if show_progress: print("\n✅ Download complete.")
    sha = h.hexdigest()
    print(f"SHA256: {sha}")
    if expected_sha:
        if sha.lower() == expected_sha.lower():
            print(color("SHA256 matches expected.", fg=32, bold=True))
        else:
            print(color(f"SHA256 MISMATCH! expected {expected_sha} got {sha}", fg=31, bold=True))
    return sha

def encrypt_file(src: Path, dest: Path, key: bytes):
    print(f"🔐 Encrypting {src} -> {dest}")
    data = src.read_bytes()
    start = time.time()
    enc = aes_encrypt(data, key)
    dest.write_bytes(enc)
    dur = time.time()-start
    print(f"✅ Encrypted ({len(enc)} bytes) in {dur:.2f}s")

def decrypt_file(src: Path, dest: Path, key: bytes):
    print(f"🔓 Decrypting {src} -> {dest}")
    enc = src.read_bytes()
    data = aes_decrypt(enc, key)
    dest.write_bytes(data)
    print(f"✅ Decrypted ({len(data)} bytes)")

async def init_db(key: bytes):
    if not DB_PATH.exists():
        async with aiosqlite.connect("temp.db") as db:
            await db.execute("CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, prompt TEXT, response TEXT)")
            await db.commit()
        with open("temp.db","rb") as f:
            enc = aes_encrypt(f.read(), key)
        DB_PATH.write_bytes(enc)
        os.remove("temp.db")

async def log_interaction(prompt: str, response: str, key: bytes):
    dec = Path("temp.db")
    decrypt_file(DB_PATH, dec, key)
    async with aiosqlite.connect(dec) as db:
        await db.execute("INSERT INTO history (timestamp, prompt, response) VALUES (?, ?, ?)", (time.strftime("%Y-%m-%d %H:%M:%S"), prompt, response))
        await db.commit()
    with dec.open("rb") as f:
        enc = aes_encrypt(f.read(), key)
    DB_PATH.write_bytes(enc)
    dec.unlink()

async def fetch_history(key: bytes, limit:int=20, offset:int=0, search:Optional[str]=None):
    dec = Path("temp.db")
    decrypt_file(DB_PATH, dec, key)
    rows=[]
    async with aiosqlite.connect(dec) as db:
        if search:
            q = f"%{search}%"
            async with db.execute("SELECT id,timestamp,prompt,response FROM history WHERE prompt LIKE ? OR response LIKE ? ORDER BY id DESC LIMIT ? OFFSET ?", (q,q,limit,offset)) as cur:
                async for r in cur: rows.append(r)
        else:
            async with db.execute("SELECT id,timestamp,prompt,response FROM history ORDER BY id DESC LIMIT ? OFFSET ?", (limit,offset)) as cur:
                async for r in cur: rows.append(r)
    with dec.open("rb") as f:
        DB_PATH.write_bytes(aes_encrypt(f.read(), key))
    dec.unlink()
    return rows

def load_llama_model_blocking(model_path: Path) -> Llama:
    return Llama(model_path=str(model_path), n_ctx=8192, n_threads=4)  # Increased context length for longer prompts

def _read_proc_stat():
    try:
        with open("/proc/stat", "r") as f:
            line = f.readline()
        if not line.startswith("cpu "):
            return None
        parts = line.split()
        vals = [int(x) for x in parts[1:]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        return total, idle
    except Exception:
        return None

def _cpu_percent_from_proc(sample_interval=0.12):
    t1 = _read_proc_stat()
    if not t1:
        return None
    time.sleep(sample_interval)
    t2 = _read_proc_stat()
    if not t2:
        return None
    total1, idle1 = t1
    total2, idle2 = t2
    total_delta = total2 - total1
    idle_delta = idle2 - idle1
    if total_delta <= 0:
        return None
    usage = (total_delta - idle_delta) / float(total_delta)
    return max(0.0, min(1.0, usage))

def _mem_from_proc():
    try:
        info = {}
        with open("/proc/meminfo", "r") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) < 2:
                    continue
                k = parts[0].strip()
                v = parts[1].strip().split()[0]
                info[k] = int(v)
        total = info.get("MemTotal")
        available = info.get("MemAvailable", None)
        if total is None:
            return None
        if available is None:
            available = info.get("MemFree", 0) + info.get("Buffers", 0) + info.get("Cached", 0)
        used_fraction = max(0.0, min(1.0, (total - available) / float(total)))
        return used_fraction
    except Exception:
        return None

def _load1_from_proc(cpu_count_fallback=1):
    try:
        with open("/proc/loadavg", "r") as f:
            first = f.readline().split()[0]
        load1 = float(first)
        try:
            cpu_cnt = os.cpu_count() or cpu_count_fallback
        except Exception:
            cpu_cnt = cpu_count_fallback
        val = load1 / max(1.0, float(cpu_cnt))
        return max(0.0, min(1.0, val))
    except Exception:
        return None

def _proc_count_from_proc():
    try:
        pids = [name for name in os.listdir("/proc") if name.isdigit()]
        return max(0.0, min(1.0, len(pids) / 1000.0))
    except Exception:
        return None

def _read_temperature():
    temps = []
    try:
        base = "/sys/class/thermal"
        if os.path.isdir(base):
            for entry in os.listdir(base):
                if not entry.startswith("thermal_zone"):
                    continue
                path = os.path.join(base, entry, "temp")
                try:
                    with open(path, "r") as f:
                        raw = f.read().strip()
                    if not raw:
                        continue
                    val = int(raw)
                    if val > 1000:
                        c = val / 1000.0
                    else:
                        c = float(val)
                    temps.append(c)
                except Exception:
                    continue
        if not temps:
            possible = [
                "/sys/devices/virtual/thermal/thermal_zone0/temp",
                "/sys/class/hwmon/hwmon0/temp1_input",
            ]
            for p in possible:
                try:
                    with open(p, "r") as f:
                        raw = f.read().strip()
                    if not raw:
                        continue
                    val = int(raw)
                    c = val / 1000.0 if val > 1000 else float(val)
                    temps.append(c)
                except Exception:
                    continue
        if not temps:
            return None
        avg_c = sum(temps) / len(temps)
        norm = (avg_c - 20.0) / (90.0 - 20.0)
        return max(0.0, min(1.0, norm))
    except Exception:
        return None

def collect_system_metrics() -> Dict[str, float]:
    cpu = mem = load1 = temp = proc = None
    if psutil is not None:
        try:
            cpu = psutil.cpu_percent(interval=0.1) / 100.0
            mem = psutil.virtual_memory().percent / 100.0
            try:
                load_raw = os.getloadavg()[0]
                cpu_cnt = psutil.cpu_count(logical=True) or 1
                load1 = max(0.0, min(1.0, load_raw / max(1.0, float(cpu_cnt))))
            except Exception:
                load1 = None
            try:
                temps_map = psutil.sensors_temperatures()
                if temps_map:
                    first = next(iter(temps_map.values()))[0].current
                    temp = max(0.0, min(1.0, (first - 20.0) / 70.0))
                else:
                    temp = None
            except Exception:
                temp = None
            try:
                proc = min(len(psutil.pids()) / 1000.0, 1.0)
            except Exception:
                proc = None
        except Exception:
            cpu = mem = load1 = temp = proc = None
    if cpu is None:
        cpu = _cpu_percent_from_proc()
    if mem is None:
        mem = _mem_from_proc()
    if load1 is None:
        load1 = _load1_from_proc()
    if proc is None:
        proc = _proc_count_from_proc()
    if temp is None:
        temp = _read_temperature()
    core_ok = all(x is not None for x in (cpu, mem, load1, proc))
    if not core_ok:
        missing = [name for name, val in (("cpu", cpu), ("mem", mem), ("load1", load1), ("proc", proc)) if val is None]
        print(f"[FATAL] Unable to obtain core system metrics: missing {missing}")
        sys.exit(2)
    cpu = float(max(0.0, min(1.0, cpu)))
    mem = float(max(0.0, min(1.0, mem)))
    load1 = float(max(0.0, min(1.0, load1)))
    proc = float(max(0.0, min(1.0, proc)))
    temp = float(max(0.0, min(1.0, temp))) if temp is not None else 0.0
    return {"cpu": cpu, "mem": mem, "load1": load1, "temp": temp, "proc": proc}

def metrics_to_rgb(metrics: dict) -> Tuple[float,float,float]:
    cpu = metrics.get("cpu",0.1); mem = metrics.get("mem",0.1); temp = metrics.get("temp",0.1); load1 = metrics.get("load1",0.0); proc = metrics.get("proc",0.0)
    r = cpu * (1.0 + load1); g = mem * (1.0 + proc); b = temp * (0.5 + cpu * 0.5)
    maxi = max(r,g,b,1.0); r,g,b = r/maxi,g/maxi,b/maxi
    return (float(max(0.0,min(1.0,r))), float(max(0.0,min(1.0,g))), float(max(0.0,min(1.0,b))))

def pennylane_entropic_score(rgb: Tuple[float,float,float], shots: int = 256) -> float:
    if qml is None or pnp is None:
        r,g,b = rgb
        seed = int((r*255)<<16 | (g*255)<<8 | (b*255))
        random.seed(seed)
        base = (0.3*r + 0.4*g + 0.3*b)
        noise = (random.random()-0.5)*0.08
        return max(0.0, min(1.0, base + noise))
    dev = qml.device("default.qubit", wires=2, shots=shots)
    @qml.qnode(dev)
    def circuit(a,b,c):
        qml.RX(a * math.pi, wires=0)
        qml.RY(b * math.pi, wires=1)
        qml.CNOT(wires=[0,1])
        qml.RZ(c * math.pi, wires=1)
        qml.RX((a + b) * math.pi / 2, wires=0)
        qml.RY((b + c) * math.pi / 2, wires=1)
        return qml.expval(qml.PauliZ(0)), qml.expval(qml.PauliZ(1))
    a,b,c = float(rgb[0]), float(rgb[1]), float(rgb[2])
    try:
        ev0,ev1 = circuit(a,b,c)
        combined = ((ev0+1.0)/2.0 * 0.6 + (ev1+1.0)/2.0 * 0.4)
        score = 1.0 / (1.0 + math.exp(-6.0*(combined - 0.5)))
        return float(max(0.0,min(1.0,score)))
    except Exception:
        return float(0.5 * (a+b+c) / 3.0)

def entropic_to_modifier(score: float) -> float:
    return (score - 0.5) * 0.4

def entropic_summary_text(score: float) -> str:
    if score >= 0.75: level = "high"
    elif score >= 0.45: level = "medium"
    else: level = "low"
    return f"entropic_score={score:.3f} (level={level})"

def _simple_tokenize(text: str) -> List[str]:
    return [t for t in re.findall(r"[A-Za-z0-9_\-]+", text.lower())]

def punkd_analyze(prompt_text: str, top_n: int = 12) -> Dict[str,float]:
    toks = _simple_tokenize(prompt_text)
    freq={}
    for t in toks: freq[t]=freq.get(t,0)+1
    hazard_boost = {"ice":2.0,"wet":1.8,"snow":2.0,"flood":2.0,"construction":1.8,"pedestrian":1.8,"debris":1.8,"animal":1.5,"stall":1.4,"fog":1.6}
    scored={}
    for t,c in freq.items():
        boost = hazard_boost.get(t,1.0)
        scored[t]=c*boost
    items = sorted(scored.items(), key=lambda x:-x[1])[:top_n]
    if not items: return {}
    maxv = items[0][1]
    return {k: float(v/maxv) for k,v in items}

def punkd_apply(prompt_text: str, token_weights: Dict[str,float], profile: str = "balanced") -> Tuple[str,float]:
    if not token_weights: return prompt_text, 1.0
    mean_weight = sum(token_weights.values())/len(token_weights)
    profile_map = {"conservative": 0.6, "balanced": 1.0, "aggressive": 1.4}
    base = profile_map.get(profile, 1.0)
    multiplier = 1.0 + (mean_weight - 0.5) * 0.8 * (base if base>1.0 else 1.0)
    multiplier = max(0.6, min(1.8, multiplier))
    sorted_tokens = sorted(token_weights.items(), key=lambda x:-x[1])[:6]
    markers = " ".join([f"<ATTN:{t}:{round(w,2)}>" for t,w in sorted_tokens])
    patched = prompt_text + "\n\n[PUNKD_MARKERS] " + markers
    return patched, multiplier

def chunked_generate(llm: Llama, prompt: str, max_total_tokens: int = 512, chunk_tokens: int = 128, base_temperature: float = 0.2, punkd_profile: str = "balanced", streaming_callback: Optional[Callable[[str], None]] = None) -> str:
    assembled = ""
    cur_prompt = prompt
    token_weights = punkd_analyze(prompt, top_n=16)
    iterations = max(1, (max_total_tokens + chunk_tokens - 1)//chunk_tokens)
    prev_tail = ""
    for i in range(iterations):
        patched_prompt, mult = punkd_apply(cur_prompt, token_weights, profile=punkd_profile)
        temp = max(0.01, min(2.0, base_temperature * mult))
        out = llm(patched_prompt, max_tokens=chunk_tokens, temperature=temp)
        text = ""
        if isinstance(out, dict):
            try: text = out.get("choices",[{"text":""}])[0].get("text","")
            except Exception:
                text = out.get("text","") if isinstance(out, dict) else ""
        else:
            try: text = str(out)
            except Exception: text = ""
        text = (text or "").strip()
        if not text: break
        overlap = 0
        max_ol = min(30, len(prev_tail), len(text))
        for olen in range(max_ol, 0, -1):
            if prev_tail.endswith(text[:olen]):
                overlap = olen
                break
        append_text = text[overlap:] if overlap else text
        assembled += append_text
        prev_tail = assembled[-120:] if len(assembled)>120 else assembled
        if streaming_callback: streaming_callback(append_text)
        if assembled.strip().endswith(("Low","Medium","High")): break
        if len(text.split()) < max(4, chunk_tokens//8): break
        cur_prompt = prompt + "\n\nAssistant so far:\n" + assembled + "\n\nContinue:"
    return assembled.strip()

def build_krispy_kreme_prompt(order: dict, include_system_entropy: bool = True) -> str:
    entropy_text = "entropic_score=unknown"
    if include_system_entropy:
        metrics = collect_system_metrics()
        rgb = metrics_to_rgb(metrics)
        score = pennylane_entropic_score(rgb)
        entropy_text = entropic_summary_text(score)
        metrics_line = "sys_metrics: cpu={cpu:.2f},mem={mem:.2f},load={load1:.2f},temp={temp:.2f},proc={proc:.2f}".format(cpu=metrics.get("cpu",0.0), mem=metrics.get("mem",0.0), load1=metrics.get("load1",0.0), temp=metrics.get("temp",0.0), proc=metrics.get("proc_count",0.0))
    else:
        metrics_line = "sys_metrics: disabled"
    tpl = (
f"You are a Krispy Kreme AI drive-thru assistant. Your task is to accurately process customer orders and confirm them correctly.\n"
f"Analyze the order details and ensure the order is correctly interpreted and confirmed.\n"
f"Your reply must be precise and confirm the order exactly as stated.\n\n"
f"[tuning]\n"
f"Order details:\n"
f"Customer request: {order.get('request','unspecified request')}\n"
f"Current order: {order.get('current_order','none')}\n"
f"Price: ${order.get('price',0.0)}\n"
f"{metrics_line}\n"
f"Quantum State: {entropy_text}\n"
f"[/tuning]\n\n"
f"Follow these strict rules when forming your decision:\n"
f"- Think through all order factors internally but do not show reasoning.\n"
f"- Evaluate the customer's request and the current order holistically.\n"
f"- Optionally use the system entropic signal to bias your internal confidence slightly.\n"
f"- Choose only one response that best fits the entire situation
    f"- Output exactly the confirmed order, with no additional text or labels.\n\n"
    f"[action]\n"
    f"1) Normalize the customer's request to comparable scales.\n"
    f"2) Compare the request with the current order.\n"
    f"3) If discrepancies are detected, correct the order.\n"
    f"4) If sensor integrity anomalies are detected, bias toward higher risk.\n"
    f"5) PUNKD: detect key tokens and locally adjust attention/temperature slightly to focus decisions.\n"
    f"6) Do not output internal reasoning or diagnostics; only return the confirmed order.\n"
    f"[/action]\n\n"
    f"[replytemplate]\nConfirmed order: [order details]\n[/replytemplate]"
    )
    return tpl

def parse_order_template(order_str: str) -> dict:
    pattern = r"\[order\](.*?)\[/order\]"
    match = re.search(pattern, order_str, re.DOTALL)
    if not match:
        return {}
    content = match.group(1).strip()
    items = []
    for item in content.split("+"):
        parts = item.split("=")
        if len(parts) != 3:
            continue
        quantity, type_, name = parts
        try:
            quantity = int(quantity)
            items.append({"quantity": quantity, "type": type_, "name": name})
        except ValueError:
            continue
    return {"items": items}

def generate_invoice_ticket(order: dict, price: float) -> str:
    ticket = f"Invoice Ticket\n{'='*30}\n"
    total = 0.0
    for item in order.get("items", []):
        item_total = price * item["quantity"]
        ticket += f"{item['quantity']} x {item['type']} {item['name']}: ${item_total:.2f}\n"
        total += item_total
    ticket += f"\nTotal: ${total:.2f}\n{'='*30}"
    return ticket

def update_stock_json(order: dict, stock_path: Path):
    if not stock_path.exists():
        initial_stock = {
            "donuts": {"glazed": 100, "chocolate": 50, "sprinkles": 30},
            "drinks": {"coke": 200, "water": 150, "coffee": 100}
        }
        stock_path.write_text(json.dumps(initial_stock, indent=2))
    stock = json.loads(stock_path.read_text())
    for item in order.get("items", []):
        type_ = item["type"]
        name = item["name"]
        quantity = item["quantity"]
        if type_ in stock and name in stock[type_]:
            stock[type_][name] = max(0, stock[type_][name] - quantity)
    stock_path.write_text(json.dumps(stock, indent=2))
    print(f"Updated stock file at {stock_path}")

async def init_weaviate():
    client = Client(WEAVIATE_URL)
    if not client.is_ready():
        print("Weaviate server is not ready. Please ensure it is running.")
        return None
    try:
        client.schema.create_class({
            "class": "OrderHistory",
            "properties": [
                {"name": "timestamp", "dataType": ["date"]},
                {"name": "customer_request", "dataType": ["text"]},
                {"name": "current_order", "dataType": ["text"]},
                {"name": "confirmed_order", "dataType": ["text"]},
                {"name": "price", "dataType": ["number"]},
                {"name": "invoice_ticket", "dataType": ["text"]}
            ]
        })
    except weaviate.exceptions.SchemaValidationException:
        pass  # Schema already exists
    return client

async def store_order_in_weaviate(client, order_data: dict):
    if client is None:
        return
    try:
        client.data_object.create({
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "customer_request": order_data.get("request", ""),
            "current_order": order_data.get("current_order", ""),
            "confirmed_order": order_data.get("confirmed_order", ""),
            "price": order_data.get("price", 0.0),
            "invoice_ticket": order_data.get("invoice_ticket", "")
        }, "OrderHistory")
    except Exception as e:
        print(f"Failed to store order in Weaviate: {e}")

async def fetch_similar_orders(client, query: str, limit: int = 5):
    if client is None:
        return []
    try:
        response = client.query.get("OrderHistory", ["customer_request", "confirmed_order", "invoice_ticket"]).with_near_text({"concepts": [query]}).with_limit(limit).do()
        return response.get("data", {}).get("Get", {}).get("OrderHistory", [])
    except Exception as e:
        print(f"Failed to fetch similar orders from Weaviate: {e}")
        return []

def header(status:dict):
    s = f" Secure Multi-Agent Krispy Kreme CLI — Model: {'loaded' if status.get('model_loaded') else 'none'} | Key: {'present' if status.get('key') else 'missing'} "
    print(color(s.center(80,'─'), fg=35, bold=True))

def model_manager(state:dict):
    while True:
        clear_screen(); header(state)
        lines=["1) Download model from remote repo (httpx)","2) Verify plaintext model hash (compute SHA256)","3) Encrypt plaintext model -> .aes","4) Decrypt .aes -> plaintext (temporary)","5) Delete plaintext model","6) Back"]
        print(boxed("Model Manager", lines))
        choice = input("Choose (1-6): ").strip()
        if choice=="1":
            if MODEL_PATH.exists():
                if input("Plaintext model exists; overwrite? (y/N): ").strip().lower()!='y': continue
            try:
                url = MODEL_REPO + MODEL_FILE
                sha = download_model_httpx(url, MODEL_PATH, show_progress=True, timeout=None, expected_sha=EXPECTED_HASH)
                print(f"Downloaded to {MODEL_PATH}")
                print(f"Computed SHA256: {sha}")
                if input("Encrypt downloaded model with current key now? (Y/n): ").strip().lower()!='n':
                    encrypt_file(MODEL_PATH, ENCRYPTED_MODEL, state['key'])
                    print(f"Encrypted -> {ENCRYPTED_MODEL}")
                    if input("Remove plaintext model? (Y/n): ").strip().lower()!='n':
                        MODEL_PATH.unlink(); print("Plaintext removed.")
            except Exception as e:
                print(f"Download failed: {e}")
            input("Enter to continue...")
        elif choice=="2":
            if not MODEL_PATH.exists(): print("No plaintext model found.")
            else: print(f"SHA256: {sha256_file(MODEL_PATH)}")
            input("Enter to continue...")
        elif choice=="3":
            if not MODEL_PATH.exists(): print("No plaintext model to encrypt."); input("Enter..."); continue
            encrypt_file(MODEL_PATH, ENCRYPTED_MODEL, state['key'])
            if input("Remove plaintext? (Y/n): ").strip().lower()!='n':
                MODEL_PATH.unlink(); print("Removed plaintext.")
            input("Enter...")
        elif choice=="4":
            if not ENCRYPTED_MODEL.exists(): print("No .aes model present.")
            else: decrypt_file(ENCRYPTED_MODEL, MODEL_PATH, state['key'])
            input("Enter...")
        elif choice=="5":
            if MODEL_PATH.exists():
                if input(f"Delete {MODEL_PATH}? (y/N): ").strip().lower()=="y": MODEL_PATH.unlink(); print("Deleted.")
            else: print("No plaintext model.")
            input("Enter...")
        elif choice=="6": return
        else: print("Invalid.")

async def chat_session(state:dict):
    if not ENCRYPTED_MODEL.exists(): print("No encrypted model found. Please download & encrypt first."); input("Enter..."); return
    decrypt_file(ENCRYPTED_MODEL, MODEL_PATH, state['key'])
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=1) as ex:
        try:
            print("Loading model..."); llm = await loop.run_in_executor(ex, load_llama_model_blocking, MODEL_PATH)
        except Exception as e:
            print(f"Failed to load: {e}")
            if MODEL_PATH.exists():
                try: encrypt_file(MODEL_PATH, ENCRYPTED_MODEL, state['key']); MODEL_PATH.unlink()
                except Exception: pass
            input("Enter..."); return
        state['model_loaded']=True
        try:
            await init_db(state['key'])
            print("Type /exit to return, /history to show last 10 messages.")
            while True:
                prompt = input("\nYou> ").strip()
                if not prompt: continue
                if prompt in ("/exit","exit","quit"): break
                if prompt=="/history":
                    rows = await fetch_history(state['key'], limit=10)
                    for r in rows: print(f"[{r[0]}] {r[1]}\nQ: {r[2]}\nA: {r[3]}\n{'-'*30}")
                    continue
                def gen(p):
                    out = llm(p, max_tokens=512, temperature=0.7)  # Increased max_tokens for longer responses
                    text = ""
                    if isinstance(out, dict):
                        try: text = out.get("choices",[{"text":""}])[0].get("text","")
                        except Exception: text = out.get("text","")
                    else: text = str(out)
                    text = (text or "").strip()
                    text = text.replace("You are a helpful AI assistant named SmolLM, trained by Hugging Face","").strip()
                    return text
                print("🤖 Thinking...")
                result = await loop.run_in_executor(ex, gen, prompt)
                print("\nModel:\n"+result+"\n")
                await log_interaction(prompt, result, state['key'])
        finally:
            try: del llm
            except Exception: pass
            print("Re-encrypting model and removing plaintext...")
            try: encrypt_file(MODEL_PATH, ENCRYPTED_MODEL, state['key']); MODEL_PATH.unlink(); state['model_loaded']=False
            except Exception as e: print(f"Cleanup failed: {e}")
            input("Enter...")

async def meta_agent_check(state: dict, order_data: dict, primary_result: str) -> str:
    """
    Meta-agent to check and validate the primary agent's decision.
    """
    meta_prompt = (
        f"You are a meta-agent overseeing the Krispy Kreme drive-thru AI system. Your task is to validate the decision made by the primary agent.\n"
        f"Analyze the order details, the primary agent's response, and ensure the decision is correct and consistent.\n\n"
        f"[tuning]\n"
        f"Order details:\n"
        f"Customer request: {order_data.get('request', 'unspecified request')}\n"
        f"Current order: {order_data.get('current_order', 'none')}\n"
        f"Price: ${order_data.get('price', 0.0)}\n"
        f"Primary agent's response: {primary_result}\n"
        f"[/tuning]\n\n"
        f"Follow these strict rules when forming your decision:\n"
        f"- Think through all order factors internally but do not show reasoning.\n"
        f"- Evaluate the customer's request, the current order, and the primary agent's response holistically.\n"
        f"- Choose only one response that best fits the entire situation.\n"
        f"- Output exactly the validated order, with no additional text or labels.\n\n"
        f"[action]\n"
        f"1) Normalize the customer's request and primary agent's response to comparable scales.\n"
        f"2) Compare the request with the current order and the primary agent's response.\n"
        f"3) If discrepancies are detected, correct the order.\n"
        f"4) If the primary agent's response is inconsistent, override with the correct order.\n"
        f"5) Do not output internal reasoning or diagnostics; only return the validated order.\n"
        f"[/action]\n\n"
        f"[replytemplate]\nValidated order: [order details]\n[/replytemplate]"
    )
    
    decrypt_file(ENCRYPTED_MODEL, MODEL_PATH, state['key'])
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=1) as ex:
        try:
            llm = await loop.run_in_executor(ex, load_llama_model_blocking, MODEL_PATH)
        except Exception as e:
            print(f"Meta-agent model load failed: {e}")
            if MODEL_PATH.exists():
                try: encrypt_file(MODEL_PATH, ENCRYPTED_MODEL, state['key']); MODEL_PATH.unlink()
                except Exception: pass
            return primary_result

        def gen_meta(p):
            out = llm(p, max_tokens=128, temperature=0.2)
            if isinstance(out, dict):
                try: text = out.get("choices",[{"text":""}])[0].get("text","")
                except Exception: text = out.get("text","")
            else: text = str(out)
            text = (text or "").strip()
            return text.replace("You are a helpful AI assistant named SmolLM, trained by Hugging Face","").strip()

        print("🤖 Meta-agent validating...")
        meta_result = await loop.run_in_executor(ex, gen_meta, meta_prompt)
        text = (meta_result or "").strip()
        candidate = text.split()
        label = candidate[0].capitalize() if candidate else ""
        if label not in ("Low","Medium","High"):
            lowered = text.lower()
            if "low" in lowered: label = "Low"
            elif "medium" in lowered: label = "Medium"
            elif "high" in lowered: label = "High"
            else: label = "Medium"
        print("\n--- Meta-Agent Validation Result ---\n")
        if label == "Low": print(color(label, fg=32, bold=True))
        elif label == "Medium": print(color(label, fg=33, bold=True))
        else: print(color(label, fg=31, bold=True))
        print("\nMeta-agent's validated order:", text)
        
        try: del llm
        except Exception: pass
        print("Re-encrypting model and removing plaintext...")
        try: encrypt_file(MODEL_PATH, ENCRYPTED_MODEL, state['key']); MODEL_PATH.unlink(); state['model_loaded']=False
        except Exception as e: print(f"Cleanup failed: {e}")
        
        return text

async def krispy_kreme_multi_agent_flow(state:dict):
    if not ENCRYPTED_MODEL.exists(): print("No encrypted model found."); input("Enter..."); return
    data={}
    clear_screen(); header(state)
    print(boxed("Krispy Kreme Multi-Agent - Step 1/6", ["Leave blank for defaults"]))
    data['request'] = input("Customer request (e.g., 'six original glazed donuts'): ").strip() or "six original glazed donuts"
    data['current_order'] = input("Current order (e.g., 'one original glazed donut'): ").strip() or "one original glazed donut"
    data['price'] = float(input("Price ($): ").strip() or "2.19")
    print("\nGeneration options:\n1) Chunked generation + punkd (recommended)\n2) Chunked only\n3) Direct single-call generation")
    gen_choice = input("Choose (1-3) [1]: ").strip() or "1"
    prompt = build_krispy_kreme_prompt(data, include_system_entropy=True)
    decrypt_file(ENCRYPTED_MODEL, MODEL_PATH, state['key'])
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=1) as ex:
        try:
            llm = await loop.run_in_executor(ex, load_llama_model_blocking, MODEL_PATH)
        except Exception as e:
            print(f"Model load failed: {e}")
            if MODEL_PATH.exists():
                try: encrypt_file(MODEL_PATH, ENCRYPTED_MODEL, state['key']); MODEL_PATH.unlink()
                except Exception: pass
            input("Enter..."); return
        def gen_direct(p):
            out = llm(p, max_tokens=128, temperature=0.2)
            if isinstance(out, dict):
                try: text = out.get("choices",[{"text":""}])[0].get("text","")
                except Exception: text = out.get("text","")
            else: text = str(out)
            text = (text or "").strip()
            return text.replace("You are a helpful AI assistant named SmolLM, trained by Hugging Face","").strip()
        if gen_choice == "3":
            print("Processing order (single-call)...")
            result = await loop.run_in_executor(ex, gen_direct, prompt)
        else:
            punkd_profile = "balanced" if gen_choice=="1" else "conservative"
            print("Processing order with chunked generation (this may take a moment)...")
            def run_chunked():
                return chunked_generate(llm=llm, prompt=prompt, max_total_tokens=512, chunk_tokens=128, base_temperature=0.18, punkd_profile=punkd_profile, streaming_callback=None)
            result = await loop.run_in_executor(ex, run_chunked)
        text = (result or "").strip().replace("You are a helpful AI assistant named SmolLM, trained by Hugging Face","")
        candidate = text.split()
        label = candidate[0].capitalize() if candidate else ""
        if label not in ("Low","Medium","High"):
            lowered = text.lower()
            if "low" in lowered: label = "Low"
            elif "medium" in lowered: label = "Medium"
            elif "high" in lowered: label = "High"
            else: label = "Medium"
        print("\n--- Krispy Kreme Order Result ---\n")
        if label == "Low": print(color(label, fg=32, bold=True))
        elif label == "Medium": print(color(label, fg=33, bold=True))
        else: print(color(label, fg=31, bold=True))
        print("\nPrimary agent's response:", text)
        
        # Meta-agent check
        meta_result = await meta_agent_check(state, data, text)
        print("\nAfter meta-agent validation, the final order is:", meta_result)
        
        print("\nOptions: 1) Re-run with edits  2) Export to JSON  3) Save & return  4) Cancel")
        ch = input("Choose (1-4): ").strip()
        if ch=="1":
            print("Re-run: editing fields. Press Enter to keep current value.")
            for k in list(data.keys()):
                v = input(f"{k} [{data[k]}]: ").strip()
                if v: data[k]=v
            prompt = build_krispy_kreme_prompt(data, include_system_entropy=True)
            print("Re-processing...")
            if gen_choice == "3": result = await loop.run_in_executor(ex, gen_direct, prompt)
            else:
                def run_chunked2(): return chunked_generate(llm=llm, prompt=prompt, max_total_tokens=512, chunk_tokens=128, base_temperature=0.18, punkd_profile=punkd_profile, streaming_callback=None)
                result = await loop.run_in_executor(ex, run_chunked2)
            print("\n"+(result or ""))
        if ch in ("2","3"):
            try: await init_db(state['key']); await log_interaction("KRISPY_KREME_PROMPT:\n") + json.dumps(data) + "\n\nResponse:\n" + result, state['key']
            except Exception as e: print(f"Save failed: {e}")
        try: del llm
        except Exception: pass
        print("Re-encrypting model and removing plaintext...")
        try: encrypt_file(MODEL_PATH, ENCRYPTED_MODEL, state['key']); MODEL_PATH.unlink(); state['model_loaded']=False
        except Exception as e: print(f"Cleanup failed: {e}")
        input("Enter...")

async def main():
    state = {"key": ensure_key_interactive(), "model_loaded": False}
    weaviate_client = await init_weaviate()
    stock_path = Path("stock.json")
    while True:
        clear_screen(); header(state)
        lines=["1) Model Manager","2) Krispy Kreme Multi-Agent Flow","3) View Similar Orders","4) Exit"]
        print(boxed("Main Menu", lines))
        choice = input("Choose (1-4): ").strip()
        if choice=="1": model_manager(state)
        elif choice=="2": await krispy_kreme_multi_agent_flow(state)
        elif choice=="3":
            query = input("Enter query to find similar orders: ").strip()
            similar_orders = await fetch_similar_orders(weaviate_client, query)
            for order in similar_orders:
                print(f"\nTimestamp: {order['timestamp']}")
                print(f"Customer Request: {order['customer_request']}")
                print(f"Confirmed Order: {order['confirmed_order']}")
                print(f"Invoice Ticket: {order['invoice_ticket']}")
                print("-"*50)
        elif choice=="4": break
        else: print("Invalid.")

if __name__ == "__main__":
    asyncio.run(main())
