import argparse, csv, json, logging, re, sys, time
from collections import defaultdict, deque
from datetime import datetime
from scapy.all import IP, UDP, TCP, Raw, sniff, rdpcap, conf

log = logging.getLogger("cups_detector")
# Browse ad: <hex> <hex> <uri> "loc" "info" "make-model"
BROWSE = re.compile(r'^\s*([0-9a-f]+)\s+([0-9a-f]+)\s+(\S+)\s+"(.*?)"\s+"(.*?)"\s+"(.*?)"',
                    re.I | re.S)
URI = re.compile(r'^(ipp|ipps|http|https)://[^/:\s]+(:\d+)?(/\S*)?$')
BAD = set(';`$|&\n\r\x00')
CALLBACK_PORTS = {6310, 6311, 8631, 8080}
FLOOD_N, FLOOD_WIN = 5, 10.0


class Detector:
    def __init__(self, allow, flood_n=FLOOD_N, flood_win=FLOOD_WIN):
        self.allow, self.flood_n, self.flood_win = set(allow), flood_n, flood_win
        self.alerts, self.times, self.flooded = [], defaultdict(deque), set()
        self.stats = defaultdict(int)

    def alert(self, sev, cat, src, dst, proto, detail):
        self.alerts.append(dict(timestamp=datetime.now().isoformat(timespec="seconds"),
                                severity=sev, category=cat, src=src, dst=dst,
                                proto=proto, detail=detail))
        self.stats[cat] += 1
        log.warning("[%s/%s] %s -> %s (%s): %s", sev, cat, src, dst, proto, detail)

    def check_fields(self, src, dst, ptype, state, uri, loc, info, model, raw):
        bad = []
        if int(state, 16) not in (3, 4, 5):
            bad.append("non-standard state 0x%s" % state)
        if not URI.match(uri):
            bad.append("malformed URI %r" % uri[:48])
        for n, f in (("location", loc), ("info", info), ("make-model", model)):
            if any(c in BAD for c in f):
                bad.append("injection/control chars in " + n)
            if len(f) > 128:
                bad.append("oversized %s (%d bytes)" % (n, len(f)))
        if any(b < 9 or 13 < b < 32 for b in raw):
            bad.append("non-printable bytes")
        if bad:
            self.alert("HIGH", "malformed-fields", src, dst, "UDP/631", "; ".join(bad))

    def check_flood(self, src, dst):
        now, dq = time.time(), self.times[src]
        dq.append(now)
        while dq and now - dq[0] > self.flood_win:
            dq.popleft()
        if len(dq) >= self.flood_n and src not in self.flooded:
            self.flooded.add(src)
            self.alert("MEDIUM", "repeated-discovery", src, dst, "UDP/631",
                       "%d ads in %.0fs (>= %d)" % (len(dq), self.flood_win, self.flood_n))

    def process(self, pkt):
        if not pkt.haslayer(IP):
            return
        src, dst = pkt[IP].src, pkt[IP].dst

        if pkt.haslayer(UDP) and pkt[UDP].dport == 631 and pkt.haslayer(Raw):
            self.stats["udp631"] += 1
            raw = bytes(pkt[Raw].load)
            m = BROWSE.match(raw.decode(errors="replace"))
            if not m:
                self.alert("MEDIUM", "unexpected-udp631", src, dst, "UDP/631",
                           "non-Browse payload %r" % raw[:48])
                return
            ptype, state, uri, loc, info, model = m.groups()
            if self.allow and src not in self.allow:
                self.alert("HIGH", "unauthorized-advertisement", src, dst, "UDP/631",
                           "advertisement from non-allowlisted source for %r" % uri)
            elif not self.allow:
                self.alert("LOW", "advertisement", src, dst, "UDP/631", "ad for %r" % uri)
            self.check_fields(src, dst, ptype, state, uri, loc, info, model, raw)
            self.check_flood(src, dst)

        elif pkt.haslayer(TCP) and pkt[TCP].flags & 0x02 and not pkt[TCP].flags & 0x10:
            dport = pkt[TCP].dport
            if dport == 631:
                sev = "HIGH" if self.allow and src not in self.allow else "LOW"
                self.alert(sev, "suspicious-ipp-connection", src, dst, "TCP/631",
                           "IPP connection attempt to :631")
            elif dport in CALLBACK_PORTS and dst not in self.allow:
                self.alert("MEDIUM", "ipp-callback", src, dst, "TCP/%d" % dport,
                           "connection to advertised printer port (possible callback)")

    def export(self, path, fmt):
        with open(path, "w", newline="") as fh:
            if fmt == "json":
                json.dump(self.alerts, fh, indent=2)
            else:
                w = csv.DictWriter(fh, fieldnames=["timestamp", "severity", "category",
                                                   "src", "dst", "proto", "detail"])
                w.writeheader()
                w.writerows(self.alerts)
        log.info("exported %d alert(s) to %s (%s)", len(self.alerts), path, fmt)


def load_allow(a):
    allow = set(x.strip() for x in (a.allow or "").split(",") if x.strip())
    if a.allow_file:
        with open(a.allow_file) as fh:
            allow.update(l.split("#")[0].strip() for l in fh if l.split("#")[0].strip())
    return allow


def main():
    p = argparse.ArgumentParser(description="Scapy CUPS attack detector.")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("-r", "--read", help="offline PCAP file")
    g.add_argument("-l", "--live", action="store_true", help="live capture")
    p.add_argument("-i", "--iface")
    p.add_argument("--timeout", type=int, help="live: stop after N seconds")
    p.add_argument("--allow", help="comma-separated authorised IPs")
    p.add_argument("--allow-file", help="file of authorised IPs (one per line)")
    p.add_argument("-o", "--out", help="export alerts to this file")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("--log", dest="logfile")
    p.add_argument("-v", "--verbose", action="store_true")
    a = p.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if a.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S",
        handlers=[logging.StreamHandler(sys.stdout)] +
                 ([logging.FileHandler(a.logfile)] if a.logfile else []))
    conf.verb = 0

    det = Detector(load_allow(a))
    if det.allow:
        log.info("allowlist: %s", ", ".join(sorted(det.allow)))

    if a.read:
        log.info("reading PCAP: %s", a.read)
        for pkt in rdpcap(a.read):
            det.process(pkt)
    else:
        log.info("live capture on %s (Ctrl-C to stop)", a.iface or "default")
        sniff(iface=a.iface, filter="udp port 631 or tcp", prn=det.process,
              store=False, timeout=a.timeout)

    log.info("=== summary: %d alert(s), %d UDP/631 packet(s) ===",
             len(det.alerts), det.stats.get("udp631", 0))
    for cat in sorted(c for c in det.stats if c != "udp631"):
        log.info("  %-28s %d", cat, det.stats[cat])
    if a.out:
        det.export(a.out, a.format)


if __name__ == "__main__":
    main()
