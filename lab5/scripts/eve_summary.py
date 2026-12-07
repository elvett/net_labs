#!/usr/bin/env python3
import collections
import json
import sys


def main():
    path = sys.argv[1]
    csv = "--csv" in sys.argv
    g = collections.OrderedDict()
    for line in open(path):
        e = json.loads(line)
        if e.get("event_type") != "alert":
            continue
        k = (e["alert"]["signature_id"], e["alert"]["signature"])
        d = g.setdefault(k, {"n": 0, "src": collections.Counter(), "dst": collections.Counter(), "t": []})
        d["n"] += 1
        d["src"][e["src_ip"]] += 1
        d["dst"][f'{e["dest_ip"]}:{e.get("dest_port", "")}'] += 1
        d["t"].append(e["timestamp"])
    rows = sorted(g.items(), key=lambda kv: -kv[1]["n"])
    total = sum(v["n"] for _, v in rows)
    if csv:
        print("sid;signature;count;unique_src;top_dst;first;last")
    for (sid, sig), d in rows:
        first, last = min(d["t"]), max(d["t"])
        top_dst = ", ".join(f"{k} ({v})" for k, v in d["dst"].most_common(2))
        if csv:
            print(f"{sid};{sig};{d['n']};{len(d['src'])};{top_dst};{first};{last}")
        else:
            print(f"{d['n']:6d}  {sid}  {sig}\n        src: {len(d['src'])} унік.  dst: {top_dst}\n        {first} .. {last}")
    print(f"Всього сповіщень: {total}, сигнатур: {len(rows)}", file=sys.stderr)


if __name__ == "__main__":
    main()
