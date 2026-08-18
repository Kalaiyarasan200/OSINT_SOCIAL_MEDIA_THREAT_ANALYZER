import requests
from bs4 import BeautifulSoup, Comment
from urllib.parse import urljoin, urlparse
import tkinter as tk
from tkinter import scrolledtext, ttk
import zipfile
from tkinter import filedialog
import re
import os
import matplotlib
matplotlib.use("TkAgg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch
import threading
import time

# ==========================
# GLOBAL VARIABLES
# ==========================

apk_risk_score = 0
original_risk_score = 0
apk_size = 0
original_size = 0
apk_total_files = 0
original_total_files = 0
apk_dex_count = 0
apk_so_count = 0
apk_url_count = 0
apk_ip_count = 0
apk_suspicious_count = 0
original_db_count = 0
original_script_count = 0
original_url_count = 0
original_ip_count = 0

# ==========================
# COLOR PALETTE
# ==========================

BG_DARK     = "#0a0e1a"
BG_PANEL    = "#0f1629"
BG_CARD     = "#141d35"
ACCENT_CYAN = "#00d4ff"
ACCENT_TEAL = "#00ffcc"
ACCENT_RED  = "#ff4757"
ACCENT_ORG  = "#ffa502"
ACCENT_PURP = "#a855f7"
ACCENT_GRN  = "#2ed573"
TEXT_BRIGHT = "#e8f4fd"
TEXT_DIM    = "#6b8cad"
BORDER      = "#1e3a5f"

# ==========================
# ROOT WINDOW
# ==========================

root = tk.Tk()
root.title("OSINT Deep Vulnerability Scanner  //  v2.0")
root.geometry("1300x820")
root.configure(bg=BG_DARK)
root.resizable(True, True)

# ==========================
# FONTS
# ==========================

FONT_TITLE   = ("Courier New", 22, "bold")
FONT_SUB     = ("Courier New", 10)
FONT_BTN     = ("Courier New", 11, "bold")
FONT_LABEL   = ("Courier New", 11)
FONT_ENTRY   = ("Courier New", 12)
FONT_MONO    = ("Courier New", 10)
FONT_STAT    = ("Courier New", 9)

# ==========================
# ANIMATED SCAN LINE
# ==========================

scan_line_pos = [0]
scan_active   = [False]

# ==========================
# HEADER FRAME
# ==========================

header_frame = tk.Frame(root, bg=BG_DARK)
header_frame.pack(fill="x", padx=0, pady=0)

# Top border line
tk.Frame(header_frame, bg=ACCENT_CYAN, height=2).pack(fill="x")

inner_header = tk.Frame(header_frame, bg=BG_DARK)
inner_header.pack(fill="x", padx=20, pady=(10, 5))

# Left: badge
badge_frame = tk.Frame(inner_header, bg=ACCENT_CYAN, padx=8, pady=3)
badge_frame.pack(side=tk.LEFT, padx=(0, 14))
tk.Label(badge_frame, text="OSINT", font=("Courier New", 9, "bold"),
         fg=BG_DARK, bg=ACCENT_CYAN).pack()

# Title block
title_block = tk.Frame(inner_header, bg=BG_DARK)
title_block.pack(side=tk.LEFT)

tk.Label(title_block,
         text="DEEP VULNERABILITY SCANNER",
         font=FONT_TITLE, fg=ACCENT_CYAN, bg=BG_DARK).pack(anchor="w")

tk.Label(title_block,
         text="WEB  ·  APK  ·  ORIGINAL APP  ·  COMPARATIVE ANALYSIS",
         font=FONT_STAT, fg=TEXT_DIM, bg=BG_DARK).pack(anchor="w")

# Right: live clock
clock_label = tk.Label(inner_header, text="", font=("Courier New", 9),
                        fg=ACCENT_TEAL, bg=BG_DARK)
clock_label.pack(side=tk.RIGHT, padx=10)

def update_clock():
    t = time.strftime("%Y-%m-%d  %H:%M:%S")
    clock_label.config(text=f"[ {t} ]")
    root.after(1000, update_clock)

update_clock()

# Status ticker
status_frame = tk.Frame(header_frame, bg=BG_PANEL, pady=5)
status_frame.pack(fill="x")
tk.Frame(status_frame, bg=ACCENT_TEAL, width=4).pack(side=tk.LEFT)

status_label = tk.Label(status_frame,
                         text="  ●  SYSTEM READY  |  All modules loaded  |  Awaiting target...",
                         font=FONT_STAT, fg=ACCENT_TEAL, bg=BG_PANEL, anchor="w")
status_label.pack(side=tk.LEFT, padx=6)

# ==========================
# URL INPUT BAR
# ==========================

url_bar = tk.Frame(root, bg=BG_PANEL, pady=10)
url_bar.pack(fill="x", padx=0)

inner_url = tk.Frame(url_bar, bg=BG_PANEL)
inner_url.pack(padx=20)

tk.Label(inner_url, text="TARGET URL", font=("Courier New", 9, "bold"),
         fg=ACCENT_CYAN, bg=BG_PANEL).pack(side=tk.LEFT, padx=(0, 8))

# Entry with custom border
entry_wrap = tk.Frame(inner_url, bg=ACCENT_CYAN, padx=1, pady=1)
entry_wrap.pack(side=tk.LEFT)

url_entry = tk.Entry(entry_wrap, width=58, font=FONT_ENTRY,
                     bg="#081020", fg=ACCENT_TEAL,
                     insertbackground=ACCENT_CYAN,
                     relief="flat", bd=6)
url_entry.pack()
url_entry.insert(0, "https://example.com")

def on_focus_in(e):
    if url_entry.get() == "https://example.com":
        url_entry.delete(0, tk.END)
        url_entry.config(fg=ACCENT_TEAL)

def on_focus_out(e):
    if url_entry.get() == "":
        url_entry.insert(0, "https://example.com")
        url_entry.config(fg=TEXT_DIM)

url_entry.bind("<FocusIn>",  on_focus_in)
url_entry.bind("<FocusOut>", on_focus_out)

# Progress bar
progress_var = tk.DoubleVar()
style = ttk.Style()
style.theme_use("default")
style.configure("Cyber.Horizontal.TProgressbar",
                troughcolor=BG_CARD,
                background=ACCENT_CYAN,
                borderwidth=0,
                thickness=3)

prog_bar = ttk.Progressbar(url_bar, variable=progress_var,
                            maximum=100, style="Cyber.Horizontal.TProgressbar")
prog_bar.pack(fill="x", padx=20, pady=(6, 0))

# ==========================
# MAIN BODY
# ==========================

body = tk.Frame(root, bg=BG_DARK)
body.pack(fill="both", expand=True, padx=12, pady=(8, 8))

# ---- LEFT: OUTPUT TERMINAL ----
terminal_outer = tk.Frame(body, bg=BORDER, padx=1, pady=1)
terminal_outer.pack(side=tk.LEFT, fill="both", expand=True)

terminal_inner = tk.Frame(terminal_outer, bg=BG_CARD)
terminal_inner.pack(fill="both", expand=True)

# Terminal header bar
term_header = tk.Frame(terminal_inner, bg="#0a1628", pady=6)
term_header.pack(fill="x")

# Traffic lights
dot_frame = tk.Frame(term_header, bg="#0a1628")
dot_frame.pack(side=tk.LEFT, padx=10)
for col in [ACCENT_RED, ACCENT_ORG, ACCENT_GRN]:
    tk.Label(dot_frame, text="●", fg=col, bg="#0a1628",
             font=("Courier New", 10)).pack(side=tk.LEFT, padx=2)

tk.Label(term_header, text="SCAN OUTPUT  //  LIVE FEED",
         font=("Courier New", 9, "bold"), fg=TEXT_DIM,
         bg="#0a1628").pack(side=tk.LEFT, padx=8)

# Clear button
clear_btn = tk.Button(term_header, text="CLR",
                       font=("Courier New", 8, "bold"),
                       bg=ACCENT_RED, fg="white",
                       relief="flat", bd=0, padx=6, pady=2,
                       cursor="hand2",
                       command=lambda: output.delete(1.0, tk.END))
clear_btn.pack(side=tk.RIGHT, padx=8)

# Output text area
output = scrolledtext.ScrolledText(
    terminal_inner,
    font=FONT_MONO,
    bg="#060d1a",
    fg=ACCENT_TEAL,
    insertbackground=ACCENT_CYAN,
    relief="flat",
    bd=0,
    padx=12,
    pady=10,
    selectbackground=ACCENT_CYAN,
    selectforeground=BG_DARK
)
output.pack(fill="both", expand=True)

# Tag colors
output.tag_config("heading",   foreground=ACCENT_CYAN,  font=("Courier New", 10, "bold"))
output.tag_config("warning",   foreground=ACCENT_RED)
output.tag_config("ok",        foreground=ACCENT_GRN)
output.tag_config("info",      foreground=ACCENT_ORG)
output.tag_config("url",       foreground="#80cfff")
output.tag_config("score_low", foreground=ACCENT_GRN,  font=("Courier New", 11, "bold"))
output.tag_config("score_med", foreground=ACCENT_ORG,  font=("Courier New", 11, "bold"))
output.tag_config("score_hi",  foreground=ACCENT_RED,  font=("Courier New", 11, "bold"))
output.tag_config("dim",       foreground=TEXT_DIM)

def cprint(text, tag=None):
    if tag:
        output.insert(tk.END, text, tag)
    else:
        output.insert(tk.END, text)
    output.see(tk.END)
    root.update_idletasks()

# ---- RIGHT: CONTROL PANEL ----
ctrl_panel = tk.Frame(body, bg=BG_DARK, width=240)
ctrl_panel.pack(side=tk.RIGHT, fill="y", padx=(10, 0))
ctrl_panel.pack_propagate(False)

def make_button(parent, label, sublabel, color, cmd, icon="▶"):
    wrap = tk.Frame(parent, bg=BG_CARD, padx=1, pady=1,
                    cursor="hand2")
    wrap.pack(fill="x", pady=5)

    inner = tk.Frame(wrap, bg=BG_CARD)
    inner.pack(fill="x")

    # Left accent strip
    tk.Frame(inner, bg=color, width=3).pack(side=tk.LEFT, fill="y")

    content = tk.Frame(inner, bg=BG_CARD, padx=10, pady=10)
    content.pack(side=tk.LEFT, fill="both", expand=True)

    top_row = tk.Frame(content, bg=BG_CARD)
    top_row.pack(fill="x")

    tk.Label(top_row, text=icon, font=("Courier New", 12),
             fg=color, bg=BG_CARD).pack(side=tk.LEFT)
    tk.Label(top_row, text="  " + label,
             font=("Courier New", 10, "bold"),
             fg=TEXT_BRIGHT, bg=BG_CARD).pack(side=tk.LEFT)

    tk.Label(content, text=sublabel,
             font=("Courier New", 7),
             fg=TEXT_DIM, bg=BG_CARD, anchor="w").pack(fill="x")

    def on_enter(e):
        inner.config(bg=color)
        content.config(bg=color)
        top_row.config(bg=color)
        for w in top_row.winfo_children():
            w.config(bg=color)
        for w in content.winfo_children():
            try: w.config(bg=color)
            except: pass

    def on_leave(e):
        inner.config(bg=BG_CARD)
        content.config(bg=BG_CARD)
        top_row.config(bg=BG_CARD)
        for w in top_row.winfo_children():
            w.config(bg=BG_CARD)
        for w in content.winfo_children():
            try: w.config(bg=BG_CARD)
            except: pass

    wrap.bind("<Button-1>", lambda e: cmd())
    inner.bind("<Button-1>", lambda e: cmd())
    content.bind("<Button-1>", lambda e: cmd())
    wrap.bind("<Enter>", on_enter)
    wrap.bind("<Leave>", on_leave)
    inner.bind("<Enter>", on_enter)
    inner.bind("<Leave>", on_leave)
    content.bind("<Enter>", on_enter)
    content.bind("<Leave>", on_leave)

    return wrap

# Panel title
tk.Label(ctrl_panel, text="MODULES",
         font=("Courier New", 9, "bold"),
         fg=TEXT_DIM, bg=BG_DARK).pack(anchor="w", padx=4, pady=(4, 6))

def set_status(msg, color=ACCENT_TEAL):
    status_label.config(text=f"  ●  {msg}", fg=color)

def animate_progress(duration=2.0):
    steps = 40
    delay = duration / steps
    for i in range(steps + 1):
        progress_var.set((i / steps) * 100)
        root.update_idletasks()
        time.sleep(delay)
    progress_var.set(0)

# ==========================
# WEBSITE SCAN
# ==========================

def scan_target():
    def _run():
        output.delete(1.0, tk.END)
        url = url_entry.get().strip()

        if not url or url == "https://example.com":
            cprint("  ✖  Please enter a valid target URL\n", "warning")
            return

        set_status("SCANNING WEBSITE...", ACCENT_ORG)
        risk_score = 0

        t = threading.Thread(target=animate_progress, args=(3.0,), daemon=True)
        t.start()

        cprint("╔══════════════════════════════════════════════════════╗\n", "heading")
        cprint("║         WEBSITE SCAN INITIATED                       ║\n", "heading")
        cprint("╚══════════════════════════════════════════════════════╝\n", "heading")
        cprint(f"\n  TARGET  →  {url}\n\n", "info")

        try:
            response = requests.get(url, timeout=10)
            response.raise_for_status()
        except Exception as e:
            cprint(f"  ✖  Connection Error: {e}\n", "warning")
            set_status("SCAN FAILED", ACCENT_RED)
            return

        soup = BeautifulSoup(response.text, "html.parser")
        parsed = urlparse(url)

        # Resource Analysis
        cprint("──────────────────────────────────────────────────────\n", "dim")
        cprint("  ◈  RESOURCE LINK ANALYSIS\n\n", "heading")

        css_links = {urljoin(url, l.get("href")) for l in soup.find_all("link", rel="stylesheet") if l.get("href")}
        js_links  = {urljoin(url, s.get("src"))  for s in soup.find_all("script") if s.get("src")}

        cprint(f"  CSS Files ({len(css_links)})\n", "info")
        for c in css_links: cprint(f"    {c}\n", "url")
        if not css_links: cprint("    none detected\n", "dim")

        cprint(f"\n  JS Files ({len(js_links)})\n", "info")
        for j in js_links: cprint(f"    {j}\n", "url")
        if not js_links: cprint("    none detected\n", "dim")

        internal_links = {urljoin(url, a["href"]) for a in soup.find_all("a", href=True)
                          if parsed.netloc in urlparse(urljoin(url, a["href"])).netloc}
        external_links = {urljoin(url, a["href"]) for a in soup.find_all("a", href=True)
                          if parsed.netloc not in urlparse(urljoin(url, a["href"])).netloc}

        cprint(f"\n  Internal Links ({len(internal_links)})\n", "info")
        for l in list(internal_links)[:10]: cprint(f"    {l}\n", "url")
        if len(internal_links) > 10: cprint(f"    ... and {len(internal_links)-10} more\n", "dim")

        cprint(f"\n  External Links ({len(external_links)})\n", "info")
        for l in list(external_links)[:10]: cprint(f"    {l}\n", "url")
        if len(external_links) > 10: cprint(f"    ... and {len(external_links)-10} more\n", "dim")

        # Vulnerability Scan
        cprint("\n──────────────────────────────────────────────────────\n", "dim")
        cprint("  ◈  VULNERABILITY SCAN\n\n", "heading")

        sensitive_files = {
            ".env": "Environment File Exposure",
            ".git/HEAD": "Git Repository Exposure",
            "config.php": "Configuration File Exposure",
            "backup.zip": "Backup File Exposure",
            "database.sql": "Database Dump Exposure"
        }

        cprint("  [ Sensitive Files ]\n", "info")
        found_sensitive = False
        for file, threat in sensitive_files.items():
            test_url = urljoin(url, file)
            try:
                res = requests.get(test_url, timeout=5)
                if res.status_code == 200 and len(res.text) > 50:
                    found_sensitive = True
                    risk_score += 25
                    cprint(f"    ⚠  {threat}\n", "warning")
                    cprint(f"       URL: {test_url}\n", "url")
            except: pass
        if not found_sensitive: cprint("    ✔  No sensitive file exposure\n", "ok")

        cprint("\n  [ HTML Comments ]\n", "info")
        comments = soup.find_all(string=lambda text: isinstance(text, Comment))
        found_comment = False
        for comment in comments:
            if any(k in comment.lower() for k in ["password", "secret", "api", "token"]):
                found_comment = True
                risk_score += 10
                cprint(f"    ⚠  Sensitive comment: {comment[:80]}\n", "warning")
        if not found_comment: cprint("    ✔  No sensitive comments found\n", "ok")

        cprint("\n  [ Security Headers ]\n", "info")
        missing_headers = {
            "X-Frame-Options": "Clickjacking",
            "Content-Security-Policy": "XSS",
            "Strict-Transport-Security": "SSL Strip"
        }
        header_missing = False
        for header, attack in missing_headers.items():
            if header not in response.headers:
                header_missing = True
                risk_score += 10
                cprint(f"    ⚠  Missing: {header}  →  {attack}\n", "warning")
        if not header_missing: cprint("    ✔  All security headers present\n", "ok")

        cprint("\n  [ Form Analysis ]\n", "info")
        risky_form = False
        for form in soup.find_all("form"):
            if form.get("method", "get").lower() == "get":
                risky_form = True
                risk_score += 15
                cprint(f"    ⚠  GET method form  →  Action: {form.get('action')}\n", "warning")
        if not risky_form: cprint("    ✔  No risky forms detected\n", "ok")

        # Data Extraction
        cprint("\n──────────────────────────────────────────────────────\n", "dim")
        cprint("  ◈  DATA EXTRACTION\n\n", "heading")

        if soup.title:
            cprint(f"  Title      →  {soup.title.string}\n", "info")
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc:
            cprint(f"  Meta Desc  →  {meta_desc.get('content', '')[:100]}\n", "info")

        emails = list(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", response.text)))
        if emails:
            cprint(f"\n  Emails Found ({len(emails)})\n", "info")
            for e in emails[:10]: cprint(f"    {e}\n", "url")

        phones = list(set(re.findall(r"\+?\d[\d\s\-]{8,}\d", response.text)))
        if phones:
            cprint(f"\n  Phone Numbers ({len(phones)})\n", "info")
            for p in phones[:10]: cprint(f"    {p}\n", "url")

        images = soup.find_all("img")
        cprint(f"\n  Images Found: {len(images)}\n", "info")

        if risk_score > 100: risk_score = 100

        cprint("\n──────────────────────────────────────────────────────\n", "dim")
        cprint("  ◈  RISK ASSESSMENT\n\n", "heading")

        bar_fill = int(risk_score / 5)
        bar = "█" * bar_fill + "░" * (20 - bar_fill)
        cprint(f"  [{bar}] {risk_score}/100\n", "score_hi" if risk_score > 50 else ("score_med" if risk_score > 20 else "score_low"))

        if risk_score <= 20:
            cprint(f"  THREAT LEVEL:  LOW RISK\n", "score_low")
        elif risk_score <= 50:
            cprint(f"  THREAT LEVEL:  MEDIUM RISK\n", "score_med")
        else:
            cprint(f"  THREAT LEVEL:  HIGH RISK\n", "score_hi")

        cprint("\n╔══════════════════════════════════════════════════════╗\n", "heading")
        cprint("║         SCAN COMPLETE                                ║\n", "heading")
        cprint("╚══════════════════════════════════════════════════════╝\n", "heading")

        set_status("WEBSITE SCAN COMPLETE", ACCENT_GRN)

    threading.Thread(target=_run, daemon=True).start()

# ==========================
# APK DEEP SCAN
# ==========================

def scan_apk():
    def _run():
        global apk_risk_score, apk_size, apk_total_files
        global apk_dex_count, apk_so_count, apk_url_count
        global apk_ip_count, apk_suspicious_count

        set_status("SCANNING APK...", ACCENT_ORG)
        output.delete(1.0, tk.END)

        apk_path = filedialog.askopenfilename(title="Select APK File", filetypes=[("APK Files", "*.apk")])
        if not apk_path: return

        apk_dex_count = apk_so_count = apk_url_count = apk_ip_count = apk_suspicious_count = 0
        apk_size = os.path.getsize(apk_path) / (1024 * 1024)
        risk_score = 0

        t = threading.Thread(target=animate_progress, args=(4.0,), daemon=True)
        t.start()

        cprint("╔══════════════════════════════════════════════════════╗\n", "heading")
        cprint("║         APK DEEP SCAN INITIATED                      ║\n", "heading")
        cprint("╚══════════════════════════════════════════════════════╝\n", "heading")
        cprint(f"\n  FILE  →  {os.path.basename(apk_path)}\n", "info")
        cprint(f"  SIZE  →  {round(apk_size, 2)} MB\n\n", "info")

        apk = zipfile.ZipFile(apk_path, "r")
        file_list = apk.namelist()
        apk_total_files = len(file_list)

        cprint(f"  Total Files  →  {apk_total_files}\n\n", "info")

        cprint("──────────────────────────────────────────────────────\n", "dim")
        cprint("  ◈  DEX FILES\n\n", "heading")
        for f in file_list:
            if f.endswith(".dex"):
                apk_dex_count += 1
                risk_score += 5
                cprint(f"    {f}\n", "url")
        if apk_dex_count == 0: cprint("    none found\n", "dim")

        cprint("\n──────────────────────────────────────────────────────\n", "dim")
        cprint("  ◈  NATIVE LIBRARIES (.so)\n\n", "heading")
        for f in file_list:
            if f.endswith(".so"):
                apk_so_count += 1
                risk_score += 5
                cprint(f"    {f}\n", "url")
        if apk_so_count == 0: cprint("    none found\n", "dim")

        cprint("\n──────────────────────────────────────────────────────\n", "dim")
        cprint("  ◈  STRING ANALYSIS\n\n", "heading")

        suspicious_keywords = ["password", "token", "apikey", "secret", "admin"]

        for f in file_list:
            try:
                data = apk.read(f).decode(errors="ignore")
                for u in re.findall(r'https?://[^\s"]+', data):
                    apk_url_count += 1
                    cprint(f"    URL  →  {u[:90]}\n", "url")
                for ip in re.findall(r'\d+\.\d+\.\d+\.\d+', data):
                    apk_ip_count += 1
                    risk_score += 2
                    cprint(f"    IP   →  {ip}\n", "info")
                for kw in suspicious_keywords:
                    if kw in data.lower():
                        apk_suspicious_count += 1
                        risk_score += 3
                        cprint(f"    ⚠  Suspicious keyword: {kw}\n", "warning")
            except: pass

        if risk_score > 100: risk_score = 100
        apk_risk_score = risk_score

        cprint("\n──────────────────────────────────────────────────────\n", "dim")
        bar_fill = int(risk_score / 5)
        bar = "█" * bar_fill + "░" * (20 - bar_fill)
        cprint(f"  APK RISK SCORE  [{bar}]  {risk_score}/100\n",
               "score_hi" if risk_score > 50 else ("score_med" if risk_score > 20 else "score_low"))

        set_status("APK SCAN COMPLETE", ACCENT_GRN)

    threading.Thread(target=_run, daemon=True).start()

# ==========================
# ORIGINAL APP SCAN
# ==========================

def scan_original_app():
    def _run():
        global original_risk_score, original_size, original_total_files
        global original_db_count, original_script_count, original_url_count, original_ip_count

        set_status("SCANNING ORIGINAL APP...", ACCENT_ORG)
        output.delete(1.0, tk.END)

        folder_path = filedialog.askdirectory()
        if not folder_path: return

        original_total_files = original_db_count = original_script_count = 0
        original_url_count = original_ip_count = 0
        risk_score = 0
        total_size = 0

        t = threading.Thread(target=animate_progress, args=(4.0,), daemon=True)
        t.start()

        cprint("╔══════════════════════════════════════════════════════╗\n", "heading")
        cprint("║         ORIGINAL APP SCAN INITIATED                  ║\n", "heading")
        cprint("╚══════════════════════════════════════════════════════╝\n", "heading")
        cprint(f"\n  FOLDER  →  {folder_path}\n\n", "info")

        for root_dir, dirs, files in os.walk(folder_path):
            for file in files:
                original_total_files += 1
                path = os.path.join(root_dir, file)
                total_size += os.path.getsize(path)

                if file.endswith((".db", ".sqlite")):
                    original_db_count += 1
                    risk_score += 5
                    cprint(f"  DATABASE  →  {file}\n", "warning")

                if file.endswith(".sh"):
                    original_script_count += 1
                    risk_score += 5
                    cprint(f"  SCRIPT    →  {file}\n", "warning")

                try:
                    with open(path, "r", errors="ignore") as f:
                        data = f.read()
                        for u in re.findall(r'https?://[^\s"]+', data):
                            original_url_count += 1
                            cprint(f"  URL  →  {u[:90]}\n", "url")
                        for ip in re.findall(r'\d+\.\d+\.\d+\.\d+', data):
                            original_ip_count += 1
                            cprint(f"  IP   →  {ip}\n", "info")
                except: pass

        original_size = total_size / (1024 * 1024)
        if risk_score > 100: risk_score = 100
        original_risk_score = risk_score

        cprint("\n──────────────────────────────────────────────────────\n", "dim")
        cprint(f"  Folder Size   →  {round(original_size, 2)} MB\n", "info")
        cprint(f"  Total Files   →  {original_total_files}\n", "info")
        cprint(f"  Databases     →  {original_db_count}\n", "info")
        cprint(f"  Scripts       →  {original_script_count}\n", "info")

        bar_fill = int(risk_score / 5)
        bar = "█" * bar_fill + "░" * (20 - bar_fill)
        cprint(f"\n  RISK SCORE  [{bar}]  {risk_score}/100\n",
               "score_hi" if risk_score > 50 else ("score_med" if risk_score > 20 else "score_low"))

        set_status("ORIGINAL APP SCAN COMPLETE", ACCENT_GRN)

    threading.Thread(target=_run, daemon=True).start()

# ==========================
# COMPARISON
# ==========================

def compare_analysis():
    output.delete(1.0, tk.END)

    cprint("╔══════════════════════════════════════════════════════╗\n", "heading")
    cprint("║         COMPARATIVE ANALYSIS REPORT                  ║\n", "heading")
    cprint("╚══════════════════════════════════════════════════════╝\n\n", "heading")

    cprint("  ┌─────────────────────────────────────────────────┐\n", "dim")
    cprint("  │  APK ANALYSIS SUMMARY                           │\n", "heading")
    cprint("  ├─────────────────────────────────────────────────┤\n", "dim")
    cprint(f"  │  Size              →  {round(apk_size,2):<6} MB\n", "info")
    cprint(f"  │  Total Files       →  {apk_total_files}\n", "info")
    cprint(f"  │  DEX Files         →  {apk_dex_count}\n", "info")
    cprint(f"  │  Native Libs       →  {apk_so_count}\n", "info")
    cprint(f"  │  Suspicious Keys   →  {apk_suspicious_count}\n", "warning" if apk_suspicious_count > 0 else "ok")
    cprint(f"  │  URLs Found        →  {apk_url_count}\n", "info")
    cprint(f"  │  IPs Found         →  {apk_ip_count}\n", "info")
    bar = "█" * int(apk_risk_score / 5) + "░" * (20 - int(apk_risk_score / 5))
    cprint(f"  │  Risk Score  [{bar}]  {apk_risk_score}/100\n",
           "score_hi" if apk_risk_score > 50 else ("score_med" if apk_risk_score > 20 else "score_low"))
    cprint("  └─────────────────────────────────────────────────┘\n\n", "dim")

    cprint("  ┌─────────────────────────────────────────────────┐\n", "dim")
    cprint("  │  ORIGINAL APP ANALYSIS SUMMARY                  │\n", "heading")
    cprint("  ├─────────────────────────────────────────────────┤\n", "dim")
    cprint(f"  │  Folder Size       →  {round(original_size,2):<6} MB\n", "info")
    cprint(f"  │  Total Files       →  {original_total_files}\n", "info")
    cprint(f"  │  Databases         →  {original_db_count}\n", "warning" if original_db_count > 0 else "ok")
    cprint(f"  │  Scripts           →  {original_script_count}\n", "warning" if original_script_count > 0 else "ok")
    cprint(f"  │  URLs Found        →  {original_url_count}\n", "info")
    cprint(f"  │  IPs Found         →  {original_ip_count}\n", "info")
    bar = "█" * int(original_risk_score / 5) + "░" * (20 - int(original_risk_score / 5))
    cprint(f"  │  Risk Score  [{bar}]  {original_risk_score}/100\n",
           "score_hi" if original_risk_score > 50 else ("score_med" if original_risk_score > 20 else "score_low"))
    cprint("  └─────────────────────────────────────────────────┘\n", "dim")

    diff = abs(apk_risk_score - original_risk_score)
    cprint(f"\n  RISK DELTA  →  {diff} points  ", "info")
    if apk_risk_score > original_risk_score:
        cprint("(APK is riskier)\n", "warning")
    elif original_risk_score > apk_risk_score:
        cprint("(Original is riskier)\n", "warning")
    else:
        cprint("(Equal risk)\n", "ok")

    set_status("COMPARISON COMPLETE", ACCENT_GRN)

# ==========================
# RISK GRAPH
# ==========================

def show_graph():
    plt.style.use("dark_background")
    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    fig.patch.set_facecolor("#0a0e1a")
    fig.suptitle("APK vs Original — Security Risk Analysis",
                 color="#00d4ff", fontsize=14, fontweight="bold", y=0.98)

    # Bar chart
    ax1 = axes[0]
    ax1.set_facecolor("#0f1629")
    labels = ["APK", "Original"]
    scores = [apk_risk_score, original_risk_score]
    colors = ["#ff4757" if s > 50 else "#ffa502" if s > 20 else "#2ed573" for s in scores]

    bars = ax1.bar(labels, scores, color=colors, width=0.4, zorder=3)
    for bar, score in zip(bars, scores):
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.5,
                 f"{score}", ha="center", va="bottom", color="white", fontweight="bold")

    ax1.set_ylim(0, 110)
    ax1.set_ylabel("Risk Score", color="#6b8cad")
    ax1.set_title("Risk Score Comparison", color="#00d4ff", pad=10)
    ax1.tick_params(colors="#6b8cad")
    ax1.axhline(50, color="#ffa502", linewidth=1, linestyle="--", alpha=0.5, label="Medium threshold")
    ax1.axhline(80, color="#ff4757", linewidth=1, linestyle="--", alpha=0.5, label="High threshold")
    ax1.legend(fontsize=8)
    ax1.grid(axis="y", color="#1e3a5f", zorder=0)
    for spine in ax1.spines.values(): spine.set_edgecolor("#1e3a5f")

    # Radar / stats chart
    ax2 = axes[1]
    ax2.set_facecolor("#0f1629")

    categories = ["URLs", "IPs", "DEX", "Libs", "Suspicious"]
    apk_vals    = [min(apk_url_count, 100), min(apk_ip_count, 100), apk_dex_count * 10, apk_so_count * 5, apk_suspicious_count * 10]
    orig_vals   = [min(original_url_count, 100), min(original_ip_count, 100), 0, 0, 0]

    x = range(len(categories))
    width = 0.35
    b1 = ax2.bar([i - width/2 for i in x], apk_vals, width, label="APK", color="#00d4ff", alpha=0.85)
    b2 = ax2.bar([i + width/2 for i in x], orig_vals, width, label="Original", color="#a855f7", alpha=0.85)

    ax2.set_xticks(list(x))
    ax2.set_xticklabels(categories, color="#6b8cad")
    ax2.set_title("Detail Metrics", color="#00d4ff", pad=10)
    ax2.tick_params(colors="#6b8cad")
    ax2.legend(fontsize=8)
    ax2.grid(axis="y", color="#1e3a5f", zorder=0)
    for spine in ax2.spines.values(): spine.set_edgecolor("#1e3a5f")

    plt.tight_layout(rect=[0, 0, 1, 0.95])
    plt.show()

# ==========================
# BUILD BUTTONS
# ==========================

make_button(ctrl_panel, "SCAN WEBSITE",     "Analyze URLs, headers,\nvulnerabilities & data",  ACCENT_CYAN,  scan_target,   "◈")
make_button(ctrl_panel, "SCAN APK FILE",    "DEX, .so libs,\nstrings & IP analysis",           ACCENT_RED,   scan_apk,      "⬡")
make_button(ctrl_panel, "SCAN ORIGINAL APP","Walk data/OBB folders\nfor scripts & databases",  ACCENT_ORG,   scan_original_app, "▣")
make_button(ctrl_panel, "COMPARE RESULTS",  "Side-by-side risk\ncomparison report",            ACCENT_PURP,  compare_analysis,  "⊞")
make_button(ctrl_panel, "SHOW RISK GRAPH",  "Visualize risk scores\nand detail metrics",       ACCENT_GRN,   show_graph,    "▶")

# Spacer + footer
tk.Frame(ctrl_panel, bg=BG_DARK, height=20).pack()
tk.Frame(ctrl_panel, bg=BORDER, height=1).pack(fill="x")
tk.Label(ctrl_panel, text="\n  OSINT Scanner v2.0\n  Powered by Python + Tkinter",
         font=("Courier New", 7), fg=TEXT_DIM, bg=BG_DARK, justify="left").pack(anchor="w", padx=4)

# ==========================
# BOOT MESSAGE
# ==========================

def boot_sequence():
    messages = [
        ("  OSINT Deep Vulnerability Scanner  //  v2.0\n", "heading"),
        ("  ─────────────────────────────────────────\n", "dim"),
        ("  [ ✔ ] Request module       loaded\n", "ok"),
        ("  [ ✔ ] BeautifulSoup4       loaded\n", "ok"),
        ("  [ ✔ ] Regex engine         loaded\n", "ok"),
        ("  [ ✔ ] Matplotlib           loaded\n", "ok"),
        ("  [ ✔ ] APK / ZIP parser     loaded\n", "ok"),
        ("  ─────────────────────────────────────────\n", "dim"),
        ("  ALL MODULES READY  →  Enter target URL or select a scan mode\n\n", "heading"),
    ]
    for msg, tag in messages:
        cprint(msg, tag)
        time.sleep(0.07)

threading.Thread(target=boot_sequence, daemon=True).start()

# ==========================
# RUN
# ==========================

root.mainloop()
