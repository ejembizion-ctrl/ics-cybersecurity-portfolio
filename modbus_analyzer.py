"""
modbus_analyzer.py
------------------
Simulates and analyses Modbus TCP traffic — the most widely used protocol
in ICS/SCADA environments (used in chemical plants, water treatment, power grids).

This tool:
  1. Generates a realistic stream of Modbus TCP packets (normal + malicious)
  2. Parses each packet and extracts key fields
  3. Applies rule-based detection for three attack patterns
  4. Produces a human-readable threat report

Why Modbus?
  Modbus has NO built-in authentication or encryption. Any device on the
  network can issue commands to a PLC — making it a prime target.
  (ICS-CERT Advisory ICSA-13-011-01A)

Usage:
    python modbus_analyzer.py
    python modbus_analyzer.py --packets 500
"""

import struct
import random
import argparse
import json
import os
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from typing import List, Optional


# ── Modbus Function Codes ────────────────────────────────────────────────────
FUNCTION_CODES = {
    0x01: "Read Coils",
    0x02: "Read Discrete Inputs",
    0x03: "Read Holding Registers",
    0x04: "Read Input Registers",
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x0F: "Write Multiple Coils",
    0x10: "Write Multiple Registers",
    0x2B: "Encapsulated Interface Transport",  # uncommon — suspicious
}

# Legitimate source IPs in our simulated plant network
LEGITIMATE_IPS = ["192.168.10.10", "192.168.10.11", "192.168.10.12"]
# PLC target IPs
PLC_IPS = ["192.168.10.100", "192.168.10.101"]

ATTACKER_IP = "10.0.0.99"   # external attacker that has breached the network


# ── Data Structures ──────────────────────────────────────────────────────────
@dataclass
class ModbusPacket:
    timestamp: str
    src_ip: str
    dst_ip: str
    transaction_id: int
    unit_id: int
    function_code: int
    function_name: str
    register_address: int
    register_value: Optional[int]    # None for read operations
    is_write: bool
    raw_hex: str


@dataclass
class Alert:
    timestamp: str
    severity: str        # HIGH / MEDIUM / LOW
    alert_type: str
    src_ip: str
    dst_ip: str
    detail: str
    function_code: int


# ── Packet Generator ─────────────────────────────────────────────────────────
def build_raw_modbus(transaction_id: int, unit_id: int,
                     func_code: int, address: int,
                     value: Optional[int] = None) -> bytes:
    """
    Construct a minimal Modbus TCP Application Data Unit (ADU).
    MBAP header: transaction_id (2), protocol_id (2=0), length (2), unit_id (1)
    PDU: function_code (1), address (2), value/quantity (2)
    """
    pdu = struct.pack(">BHH", func_code, address, value if value is not None else 1)
    length = 1 + len(pdu)           # unit_id byte + PDU
    mbap = struct.pack(">HHHB", transaction_id, 0, length, unit_id)
    return mbap + pdu


def generate_packet_stream(n: int = 200, seed: int = 7) -> List[ModbusPacket]:
    """Generate n Modbus packets: ~85% normal traffic, ~15% attack traffic."""
    random.seed(seed)
    packets = []
    base_time = datetime(2024, 6, 1, 8, 0, 0)

    for i in range(n):
        ts = base_time + timedelta(seconds=i * 3 + random.uniform(0, 2))
        attack_roll = random.random()

        # ── Normal traffic (85%) ──────────────────────────────────────────
        if attack_roll > 0.15:
            src  = random.choice(LEGITIMATE_IPS)
            dst  = random.choice(PLC_IPS)
            fc   = random.choices(
                [0x03, 0x04, 0x06, 0x10],
                weights=[40, 30, 20, 10]
            )[0]
            addr = random.randint(0, 50)
            val  = random.randint(0, 1000) if fc in (0x06, 0x10) else None

        # ── Attack 1: Reconnaissance scan — unknown IP reading all registers ─
        elif attack_roll > 0.10:
            src  = ATTACKER_IP
            dst  = random.choice(PLC_IPS)
            fc   = random.choice([0x03, 0x04])   # bulk reads
            addr = i % 100                        # sequential — scanning
            val  = None

        # ── Attack 2: Unauthorised write — attacker modifying coil/register ─
        elif attack_roll > 0.05:
            src  = ATTACKER_IP
            dst  = random.choice(PLC_IPS)
            fc   = random.choice([0x05, 0x06, 0x0F, 0x10])
            addr = random.randint(0, 10)          # targeting low addresses (safety PLCs)
            val  = random.choice([0, 9999, 65535])  # extreme values — safety boundary

        # ── Attack 3: Function code abuse — rare/dangerous FC ────────────
        else:
            src  = random.choice(LEGITIMATE_IPS)  # internal — compromised HMI
            dst  = random.choice(PLC_IPS)
            fc   = 0x2B                           # Encapsulated Interface — rarely legitimate
            addr = 0
            val  = None

        raw = build_raw_modbus(i, unit_id=1, func_code=fc, address=addr, value=val)

        packets.append(ModbusPacket(
            timestamp       = ts.strftime("%Y-%m-%d %H:%M:%S"),
            src_ip          = src,
            dst_ip          = dst,
            transaction_id  = i,
            unit_id         = 1,
            function_code   = fc,
            function_name   = FUNCTION_CODES.get(fc, f"Unknown(0x{fc:02X})"),
            register_address= addr,
            register_value  = val,
            is_write        = fc in (0x05, 0x06, 0x0F, 0x10),
            raw_hex         = raw.hex(),
        ))

    return packets


# ── Detection Engine ─────────────────────────────────────────────────────────
class ModbusDetector:
    """
    Rule-based IDS for Modbus TCP.
    In production this sits inline on a network TAP or SPAN port.
    """

    def __init__(self, whitelist_ips: List[str], plc_ips: List[str]):
        self.whitelist = set(whitelist_ips)
        self.plc_ips   = set(plc_ips)
        self.alerts: List[Alert] = []
        self._scan_tracker: dict = {}    # ip → list of (ts, addr)

    def analyse(self, packets: List[ModbusPacket]) -> None:
        for pkt in packets:
            self._rule_unknown_source(pkt)
            self._rule_unauthorised_write(pkt)
            self._rule_dangerous_function_code(pkt)
            self._rule_register_scan(pkt)
            self._rule_extreme_value(pkt)

    # ── Individual Rules ─────────────────────────────────────────────────────
    def _rule_unknown_source(self, pkt: ModbusPacket) -> None:
        if pkt.src_ip not in self.whitelist:
            self._add_alert("HIGH", "UNKNOWN_SOURCE",
                            pkt, f"Non-whitelisted IP {pkt.src_ip} communicating with PLC {pkt.dst_ip}")

    def _rule_unauthorised_write(self, pkt: ModbusPacket) -> None:
        if pkt.is_write and pkt.src_ip not in self.whitelist:
            self._add_alert("HIGH", "UNAUTHORISED_WRITE",
                            pkt, f"Write command (FC=0x{pkt.function_code:02X}) "
                                 f"to register {pkt.register_address} from unknown host")

    def _rule_dangerous_function_code(self, pkt: ModbusPacket) -> None:
        dangerous = {0x08, 0x2B, 0x64, 0x65}
        if pkt.function_code in dangerous:
            self._add_alert("HIGH", "DANGEROUS_FUNCTION_CODE",
                            pkt, f"Rarely-used/dangerous FC=0x{pkt.function_code:02X} "
                                 f"({pkt.function_name}) detected — possible exploit attempt")

    def _rule_register_scan(self, pkt: ModbusPacket) -> None:
        """Flag if the same IP reads >15 different register addresses in <60 seconds."""
        key = pkt.src_ip
        self._scan_tracker.setdefault(key, [])
        self._scan_tracker[key].append(pkt.register_address)
        # Keep last 30 packets for this source
        if len(self._scan_tracker[key]) > 30:
            self._scan_tracker[key] = self._scan_tracker[key][-30:]
        unique = len(set(self._scan_tracker[key]))
        if unique > 15 and pkt.src_ip not in self.whitelist:
            self._add_alert("MEDIUM", "REGISTER_SCAN",
                            pkt, f"{pkt.src_ip} has read {unique} unique register addresses "
                                 f"— likely reconnaissance scan")

    def _rule_extreme_value(self, pkt: ModbusPacket) -> None:
        if pkt.is_write and pkt.register_value is not None:
            if pkt.register_value > 9000 or pkt.register_value == 0:
                self._add_alert("MEDIUM", "EXTREME_REGISTER_VALUE",
                                pkt, f"Write of extreme value {pkt.register_value} "
                                     f"to register {pkt.register_address} — possible safety boundary attack")

    def _add_alert(self, severity: str, alert_type: str,
                   pkt: ModbusPacket, detail: str) -> None:
        self.alerts.append(Alert(
            timestamp     = pkt.timestamp,
            severity      = severity,
            alert_type    = alert_type,
            src_ip        = pkt.src_ip,
            dst_ip        = pkt.dst_ip,
            detail        = detail,
            function_code = pkt.function_code,
        ))


# ── Report ───────────────────────────────────────────────────────────────────
def print_report(packets: List[ModbusPacket], alerts: List[Alert], out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)

    high   = [a for a in alerts if a.severity == "HIGH"]
    medium = [a for a in alerts if a.severity == "MEDIUM"]
    low    = [a for a in alerts if a.severity == "LOW"]

    print("\n" + "═" * 64)
    print("  MODBUS TCP THREAT ANALYSIS REPORT")
    print("═" * 64)
    print(f"  Packets analysed : {len(packets)}")
    print(f"  Alerts raised    : {len(alerts)}  "
          f"[ HIGH={len(high)}  MEDIUM={len(medium)}  LOW={len(low)} ]")
    print("═" * 64)

    for sev, group in [("🔴 HIGH", high), ("🟡 MEDIUM", medium)]:
        if not group:
            continue
        print(f"\n{sev} SEVERITY ALERTS ({len(group)})")
        print("─" * 50)
        for i, a in enumerate(group[:10], 1):          # show max 10 per tier
            print(f"  [{i:02d}] {a.timestamp}  {a.alert_type}")
            print(f"       {a.src_ip} → {a.dst_ip}  |  FC=0x{a.function_code:02X}")
            print(f"       {a.detail}")

    # Save alerts to JSON
    json_path = os.path.join(out_dir, "alerts.json")
    with open(json_path, "w") as f:
        json.dump([asdict(a) for a in alerts], f, indent=2)
    print(f"\n[✓] Full alert log saved → {json_path}")

    # Save packet log to CSV
    import csv
    csv_path = os.path.join(out_dir, "packet_log.csv")
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=ModbusPacket.__dataclass_fields__.keys())
        writer.writeheader()
        writer.writerows(asdict(p) for p in packets)
    print(f"[✓] Packet log saved     → {csv_path}")
    print()


# ── Main ─────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(description="Modbus TCP SCADA Protocol Analyzer")
    parser.add_argument("--packets", type=int, default=200,
                        help="Number of packets to simulate (default: 200)")
    args = parser.parse_args()

    print(f"[→] Generating {args.packets} Modbus TCP packets …")
    packets = generate_packet_stream(n=args.packets)

    print(f"[→] Running detection rules …")
    detector = ModbusDetector(
        whitelist_ips = LEGITIMATE_IPS,
        plc_ips       = PLC_IPS,
    )
    detector.analyse(packets)

    print_report(packets, detector.alerts, out_dir="results")


if __name__ == "__main__":
    main()
