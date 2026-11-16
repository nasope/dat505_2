# CUPS Insecure Printer-Discovery Toolkit

Scapy attack + detection tools for the 2024 `cups-browsed` UDP/631 discovery
flaw (CVE-2024-47176 et al.). 

Isolated lab only.

```sh
pip install -r requirements.txt          # scapy; root to send/sniff

# attack: advertise a rogue printer, watch for the victim's callback
sudo python cups_attack.py -t <victim> --adv-ip <me> --watch --variant all

# detect: analyse a capture (or live: -l --iface eth0), export alerts
python cups_detector.py -r capture.pcap --allow-file allowlist.txt -o alerts.json
```

Run either with `-h` for all options.
