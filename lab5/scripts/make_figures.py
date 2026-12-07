#!/usr/bin/env python3
import collections
import datetime as dt
import os
import subprocess
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt

pcap, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
NET, SRV, ATK = "10.46.224.", "10.46.224.11", "10.46.224.234"
U = lambda s: dt.datetime.fromisoformat(f"2026-11-03 {s}+00:00")
RECON, SCAN = (U("09:01:48.684"), U("09:01:50.188")), (U("09:02:21.994"), U("09:02:24.347"))
FLOOD, RECOVERED = (U("09:06:57.958"), U("09:07:44.332")), U("09:08:01.007")

cmd = ["tshark", "-r", pcap, "-T", "fields", "-E", "occurrence=f",
       "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.flags",
       "-e", "tcp.analysis.retransmission", "-e", "http.response.code"]
rows = [l.split("\t") for l in subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()]

T0 = float(rows[0][0])
t0 = dt.datetime.fromtimestamp(T0, dt.timezone.utc)
sec = lambda e: t0 + dt.timedelta(seconds=int(float(e) - T0))
allp, rtx, synack, http = (collections.Counter() for _ in range(4))
for e, s, d, fl, rx, code in rows:
    k = sec(e)
    allp[k] += 1
    f = int(fl, 16) if fl else 0
    client = lambda ip: ip.startswith(NET) and ip != ATK
    if f & 2 and not f & 16 and rx and client(s):
        rtx[k] += 1
    if f & 2 and f & 16 and s == SRV and client(d):
        synack[k] += 1
    if code and s == SRV:
        http[k] += 1


def series(c, a, b):
    a = sec(a.timestamp())
    xs = [a + dt.timedelta(seconds=i) for i in range(int((b - a).total_seconds()) + 1)]
    return xs, [c.get(x, 0) for x in xs]


fmt = mdates.DateFormatter("%H:%M:%S", tz=dt.timezone.utc)

xs, ys = series(allp, t0, max(allp))
fig, ax = plt.subplots(figsize=(10, 3.6))
ax.plot(xs, ys, lw=.8, label="усі пакети / 1 с")
ax.set_yscale("symlog", linthresh=10)
for (a, b), c, n in ((RECON, "green", "розвідка"), (SCAN, "orange", "сканування"),
                     (FLOOD, "red", "SYN flood"), ((FLOOD[1], RECOVERED), "gray", "сервіс ще недоступний")):
    ax.axvspan(a, max(b, a + dt.timedelta(seconds=3)), color=c, alpha=.25, label=n)
ax.xaxis.set_major_formatter(fmt)
ax.set_xlabel("час, UTC"); ax.set_ylabel("пакетів / 1 с (log)")
ax.legend(loc="upper left", fontsize=8, ncol=2); ax.grid(alpha=.3)
fig.tight_layout(); fig.savefig(f"{out}/io_graph_full.png", dpi=150); plt.close(fig)

a, b = FLOOD[0] - dt.timedelta(seconds=60), RECOVERED + dt.timedelta(seconds=60)
fig, ax = plt.subplots(figsize=(10, 3.6))
for c, col, lab in ((rtx, "orange", "повторні SYN клієнтів"), (synack, "green", "SYN-ACK сервера клієнтам"),
                    (http, "blue", "HTTP-відповіді")):
    ax.step(*series(c, a, b), where="post", color=col, label=lab + " / 1 с",
            lw=2.5 if col == "green" else 1, ls="--" if col == "blue" else "-")
ax.axvspan(*FLOOD, color="red", alpha=.12, label="SYN flood")
ax.axvspan(FLOOD[1], RECOVERED, color="gray", alpha=.2, label="сервіс ще недоступний")
ax.xaxis.set_major_formatter(fmt)
ax.set_xlabel("час, UTC"); ax.set_ylabel("пакетів / 1 с")
ax.legend(loc="upper left", fontsize=8); ax.grid(alpha=.3)
fig.tight_layout(); fig.savefig(f"{out}/impact.png", dpi=150); plt.close(fig)

print("figures ->", out)
