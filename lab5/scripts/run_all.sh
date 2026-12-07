#!/usr/bin/env bash
# ЛР5: відтворення всього аналізу однією командою.
#   ./scripts/run_all.sh lr5_v56.pcap
# Потрібно: tshark/capinfos (Wireshark 4.x), python3, jq, docker (образ jasonish/suricata:7.0.11).
set -eu   # без pipefail: head закриває канал раніше за sort (SIGPIPE)
PCAP=${1:-lr5_v56.pcap}
NET=10.46.224.0/24; SRV=10.46.224.11; ATK=10.46.224.234
IMG=jasonish/suricata:7.0.11
cd "$(dirname "$0")/.."
mkdir -p evidence suricata/rules
export TZ=UTC   # усі часові позначки в UTC
T() { tshark -r "$PCAP" "$@" 2>/dev/null; }

# 1. Цілісність і загальні відомості
sha256sum "$PCAP" | tee evidence/sha256.txt
TZ=UTC capinfos "$PCAP" > evidence/capinfos.txt

# 2. Статистика (карта мережі)
T -q -z io,phs        > evidence/phs.txt
T -q -z conv,ip       > evidence/conv_ip.txt
T -q -z endpoints,ip  > evidence/endpoints_ip.txt
T -q -z endpoints,eth > evidence/endpoints_eth.txt
T -Y "dns.flags.response==1" -T fields -e ip.src -e ip.dst | sort | uniq -c | sort -rn > evidence/dns_responders.txt
T -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && tcp.srcport==80" -T fields -e ip.src | sort | uniq -c > evidence/http_servers.txt
T -Y "ip && !(ip.src==$NET)" -T fields -e eth.src | sort | uniq -c > evidence/external_src_macs.txt

# 3. Базова лінія та інтенсивність
T -q -z io,stat,10 > evidence/iostat10.txt
T -q -z io,stat,60,"tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==$NET && !(ip.src==$ATK) && !tcp.analysis.retransmission" > evidence/iostat60_legit_new_conn.txt
T -Y "http.time" -t ud -T fields -e frame.time -e ip.dst -e http.time > evidence/http_time.txt

# 4. Розвідка
T -Y "arp.opcode==1" -T fields -e arp.src.proto_ipv4 | sort | uniq -c | sort -rn > evidence/arp_req_by_src.txt
T -Y "arp.opcode==1 && arp.src.proto_ipv4==$ATK" -t ud -T fields -e frame.number -e frame.time -e arp.dst.proto_ipv4 > evidence/arp_sweep.txt
T -Y "arp.opcode==2 && arp.dst.proto_ipv4==$ATK" -t ud -T fields -e frame.time -e arp.src.proto_ipv4 -e arp.src.hw_mac > evidence/arp_replies.txt
T -Y "icmp" -t ud -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -e icmp.type > evidence/icmp.txt

# 5. Сканування
T -Y "ip.src==$ATK && tcp.flags.syn==1 && tcp.flags.ack==0" -t ud -T fields -e frame.time -e tcp.srcport -e tcp.dstport -e tcp.window_size_value -e tcp.options > evidence/scan_syn.txt
T -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==$SRV && ip.dst==$ATK" -T fields -e tcp.srcport | sort -n > evidence/scan_open.txt
T -Y "tcp.flags.reset==1 && ip.src==$SRV && ip.dst==$ATK" -T fields -e tcp.srcport | sort -n > evidence/scan_closed.txt
T -Y "ip.addr==$ATK && tcp" -T fields -e ip.src -e tcp.flags.str | sort | uniq -c > evidence/scan_flags.txt

# 6. DoS
FLOOD="tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==$SRV && !(ip.src==$NET)"
T -q -z io,stat,1,"$FLOOD" > evidence/iostat1_synflood.txt
T -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src | sort | uniq -c | sort -rn | head -20 > evidence/syn_by_src_top.txt
T -Y "$FLOOD" -T fields -e ip.src | sort -u | wc -l > evidence/flood_unique_src.txt
T -Y "$FLOOD" -T fields -e eth.src | sort | uniq -c > evidence/flood_src_mac.txt
T -Y "$FLOOD" -T fields -e ip.ttl | sort -n | uniq -c | wc -l > evidence/flood_distinct_ttl.txt
T -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==$SRV && !(ip.dst==$NET)" -t ud -T fields -e frame.time -e ip.dst -e tcp.analysis.retransmission > evidence/flood_synack.txt

# 7. Вплив
T -q -z io,stat,1,"tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==$NET && !(ip.src==$ATK) && tcp.analysis.retransmission","tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==$SRV && ip.dst==$NET","http.response" > evidence/iostat1_impact.txt

# 8. Suricata: ET Open, HOME_NET за замовчуванням і EXTERNAL_NET=any
docker run --rm "$IMG" suricata -V | tee evidence/suricata_version.txt
[ -s suricata/rules/rules/suricata.rules ] || docker run --rm -v "$PWD/suricata/rules:/var/lib/suricata" "$IMG" suricata-update -D /var/lib/suricata
S() { shift_out=$1; shift; rm -rf "suricata/$shift_out"; mkdir -p "suricata/$shift_out"; docker run --rm -e TZ=UTC -v "$PWD:/work" -v "$PWD/suricata/rules:/var/lib/suricata" -w /work "$IMG" \
      suricata --runmode single -k none -l "suricata/$shift_out" "$@" >/dev/null 2>&1; }
S out_default    -r "$PCAP"
S out_extany     -r "$PCAP" --set vars.address-groups.EXTERNAL_NET=any
# 8а. Перевірка, що --set застосувався: кількість IP-only правил у двох режимах
docker run --rm -v "$PWD/suricata/rules:/var/lib/suricata" "$IMG" suricata -T -v 2>&1 | grep -i "IP-only" > evidence/iponly_default.txt || true
docker run --rm -v "$PWD/suricata/rules:/var/lib/suricata" "$IMG" suricata -T -v --set vars.address-groups.EXTERNAL_NET=any 2>&1 | grep -i "IP-only" > evidence/iponly_extany.txt || true
docker run --rm -v "$PWD:/work" alpine:3.20 chown -R "$(id -u):$(id -g)" /work/suricata
for d in out_default out_extany; do
  python3 -I scripts/eve_summary.py "suricata/$d/eve.json" > "evidence/eve_$d.txt" 2>&1
done
jq -r 'select(.event_type=="alert") | .alert.signature' suricata/out_default/eve.json | sort | uniq -c | sort -rn > evidence/eve_default_jq.txt
grep -m3 '"event_type":"alert"' suricata/out_default/eve.json > evidence/eve_fragment.json

# 9. Графіки для звіту
python3 scripts/make_figures.py "$PCAP" figures/
echo "Готово: evidence/, figures/"
