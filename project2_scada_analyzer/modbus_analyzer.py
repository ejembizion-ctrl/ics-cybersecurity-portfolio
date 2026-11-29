"""Reproducible Modbus TCP packet generation, parsing, and rule detection."""

import argparse
import csv
import json
import os
import random
import struct
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import List, Optional


FUNCTION_CODES = {
    0x01: "Read Coils", 0x02: "Read Discrete Inputs",
    0x03: "Read Holding Registers", 0x04: "Read Input Registers",
    0x05: "Write Single Coil", 0x06: "Write Single Register",
    0x0F: "Write Multiple Coils", 0x10: "Write Multiple Registers",
    0x2B: "Encapsulated Interface Transport",
}
LEGITIMATE_IPS = ["192.168.10.10", "192.168.10.11", "192.168.10.12"]
PLC_IPS = ["192.168.10.100", "192.168.10.101"]
ATTACKER_IP = "10.0.0.99"
READ_FUNCTIONS = {0x01, 0x02, 0x03, 0x04}
WRITE_FUNCTIONS = {0x05, 0x06, 0x0F, 0x10}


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
    register_value: Optional[int]
    is_write: bool
    raw_hex: str


@dataclass
class Alert:
    timestamp: str
    severity: str
    alert_type: str
    src_ip: str
    dst_ip: str
    detail: str
    function_code: int


def build_raw_modbus(transaction_id: int, unit_id: int, func_code: int,
                     address: int, value: Optional[int] = None,
                     quantity: int = 1) -> bytes:
    """Build a valid minimal Modbus TCP ADU."""
    if not 0 <= address <= 65535:
        raise ValueError("Modbus address must be 0-65535")
    if func_code in READ_FUNCTIONS:
        pdu = struct.pack(">BH H".replace(" ", ""), func_code, address, quantity)
    elif func_code in (0x05, 0x06):
        if value is None:
            raise ValueError("A single-write request needs a value")
        pdu = struct.pack(">BHH", func_code, address, value)
    elif func_code == 0x0F:
        coil_count = max(1, quantity)
        byte_count = (coil_count + 7) // 8
        coil_bytes = bytearray(byte_count)
        for offset in range(coil_count):
            coil_value = 1 if value is None or value != 0 else 0
            if coil_value:
                coil_bytes[offset // 8] |= 1 << (offset % 8)
        pdu = struct.pack(">BHHB", func_code, address, coil_count, byte_count) + bytes(coil_bytes)
    elif func_code == 0x10:
        register_count = max(1, quantity)
        register_values = [value if value is not None else 0] * register_count
        if any(not 0 <= item <= 65535 for item in register_values):
            raise ValueError("Register values must be 0-65535")
        pdu = struct.pack(">BHHB", func_code, address, register_count, 2 * register_count)
        pdu += struct.pack(">" + "H" * register_count, *register_values)
    else:
        pdu = struct.pack(">BH", func_code, address)
    length = 1 + len(pdu)
    mbap = struct.pack(">HHHB", transaction_id, 0, length, unit_id)
    return mbap + pdu


def parse_modbus_tcp(raw: bytes) -> dict:
    """Parse and validate a Modbus TCP MBAP header and common PDU forms."""
    if len(raw) < 8:
        raise ValueError("Truncated Modbus TCP header")
    transaction_id, protocol_id, length, unit_id = struct.unpack(">HHHB", raw[:7])
    if protocol_id != 0:
        raise ValueError("Invalid Modbus protocol identifier")
    if length != len(raw) - 6:
        raise ValueError("Modbus length field does not match the ADU")
    pdu = raw[7:]
    if not pdu:
        raise ValueError("Missing Modbus PDU")
    function_code = pdu[0]
    address = None
    value = None
    quantity = None
    if function_code in READ_FUNCTIONS:
        if len(pdu) != 5:
            raise ValueError("Invalid read PDU length")
        address, quantity = struct.unpack(">HH", pdu[1:])
    elif function_code in (0x05, 0x06):
        if len(pdu) != 5:
            raise ValueError("Invalid single-write PDU length")
        address, value = struct.unpack(">HH", pdu[1:])
    elif function_code == 0x0F:
        if len(pdu) < 6:
            raise ValueError("Invalid multiple-coil PDU")
        address, quantity = struct.unpack(">HH", pdu[1:5])
        byte_count = pdu[5]
        if len(pdu) != 6 + byte_count:
            raise ValueError("Invalid multiple-coil byte count")
    elif function_code == 0x10:
        if len(pdu) < 6:
            raise ValueError("Invalid multiple-register PDU")
        address, quantity = struct.unpack(">HH", pdu[1:5])
        byte_count = pdu[5]
        if byte_count != quantity * 2 or len(pdu) != 6 + byte_count:
            raise ValueError("Invalid multiple-register byte count")
        if quantity:
            value = struct.unpack(">H", pdu[6:8])[0]
    elif len(pdu) >= 3:
        address = struct.unpack(">H", pdu[1:3])[0]

    return {
        "transaction_id": transaction_id,
        "unit_id": unit_id,
        "function_code": function_code,
        "function_name": FUNCTION_CODES.get(function_code, f"Unknown(0x{function_code:02X})"),
        "register_address": address if address is not None else 0,
        "register_value": value,
        "quantity": quantity,
        "is_write": function_code in WRITE_FUNCTIONS,
    }


def generate_packet_stream(n: int = 200, seed: int = 7) -> List[ModbusPacket]:
    rng = random.Random(seed)
    packets = []
    base_time = datetime(2024, 6, 1, 8, 0, 0)
    for i in range(n):
        ts = base_time + timedelta(seconds=i * 3)
        roll = rng.random()
        if roll > 0.15:
            src, dst = rng.choice(LEGITIMATE_IPS), rng.choice(PLC_IPS)
            fc = rng.choices([0x03, 0x04, 0x06, 0x10], [40, 30, 20, 10])[0]
            address, value = rng.randint(0, 50), None
            if fc in (0x06, 0x10):
                value = rng.randint(0, 1000)
        elif roll > 0.10:
            src, dst, fc = ATTACKER_IP, rng.choice(PLC_IPS), rng.choice([0x03, 0x04])
            address, value = i % 100, None
        elif roll > 0.05:
            src, dst, fc = ATTACKER_IP, rng.choice(PLC_IPS), rng.choice([0x05, 0x06, 0x0F, 0x10])
            address, value = rng.randint(0, 10), rng.choice([0, 9999, 65535])
        else:
            src, dst, fc = rng.choice(LEGITIMATE_IPS), rng.choice(PLC_IPS), 0x2B
            address, value = 0, None

        raw = build_raw_modbus(i, 1, fc, address, value)
        parsed = parse_modbus_tcp(raw)
        packets.append(ModbusPacket(
            timestamp=ts.strftime("%Y-%m-%d %H:%M:%S"),
            src_ip=src, dst_ip=dst, transaction_id=i, unit_id=parsed["unit_id"],
            function_code=parsed["function_code"], function_name=parsed["function_name"],
            register_address=parsed["register_address"], register_value=parsed["register_value"],
            is_write=parsed["is_write"], raw_hex=raw.hex(),
        ))
    return packets


class ModbusDetector:
    def __init__(self, whitelist_ips: List[str], plc_ips: List[str], scan_window_seconds: int = 60,
                 scan_unique_threshold: int = 15):
        self.whitelist = set(whitelist_ips)
        self.plc_ips = set(plc_ips)
        self.scan_window_seconds = scan_window_seconds
        self.scan_unique_threshold = scan_unique_threshold
        self.alerts: List[Alert] = []
        self._scan_tracker = {}

    def analyse(self, packets: List[ModbusPacket]) -> None:
        for packet in packets:
            self._rule_unknown_source(packet)
            self._rule_unauthorised_write(packet)
            self._rule_dangerous_function_code(packet)
            self._rule_register_scan(packet)
            self._rule_extreme_value(packet)

    def _rule_unknown_source(self, packet):
        if packet.dst_ip in self.plc_ips and packet.src_ip not in self.whitelist:
            self._add_alert("HIGH", "UNKNOWN_SOURCE", packet,
                            f"Non-whitelisted IP {packet.src_ip} communicating with PLC")

    def _rule_unauthorised_write(self, packet):
        if packet.is_write and packet.src_ip not in self.whitelist:
            self._add_alert("HIGH", "UNAUTHORISED_WRITE", packet,
                            f"Write FC=0x{packet.function_code:02X} at register "
                            f"{packet.register_address}")

    def _rule_dangerous_function_code(self, packet):
        if packet.function_code in {0x08, 0x2B, 0x64, 0x65}:
            self._add_alert("HIGH", "DANGEROUS_FUNCTION_CODE", packet,
                            f"Rare/dangerous FC=0x{packet.function_code:02X}")

    def _rule_register_scan(self, packet):
        if packet.function_code not in READ_FUNCTIONS or packet.src_ip in self.whitelist:
            return
        now = datetime.strptime(packet.timestamp, "%Y-%m-%d %H:%M:%S")
        history = self._scan_tracker.setdefault(packet.src_ip, [])
        cutoff = now - timedelta(seconds=self.scan_window_seconds)
        history[:] = [(seen, address) for seen, address in history if seen >= cutoff]
        history.append((now, packet.register_address))
        unique = len({address for _, address in history})
        if unique > self.scan_unique_threshold:
            self._add_alert("MEDIUM", "REGISTER_SCAN", packet,
                            f"{packet.src_ip} read {unique} unique addresses "
                            f"within {self.scan_window_seconds} seconds")

    def _rule_extreme_value(self, packet):
        if packet.is_write and packet.register_value is not None:
            if packet.register_value > 9000 or packet.register_value == 0:
                self._add_alert("MEDIUM", "EXTREME_REGISTER_VALUE", packet,
                                f"Extreme write value {packet.register_value}")

    def _add_alert(self, severity, alert_type, packet, detail):
        self.alerts.append(Alert(
            timestamp=packet.timestamp, severity=severity, alert_type=alert_type,
            src_ip=packet.src_ip, dst_ip=packet.dst_ip, detail=detail,
            function_code=packet.function_code,
        ))


def print_report(packets, alerts, out_dir="results"):
    os.makedirs(out_dir, exist_ok=True)
    high = [a for a in alerts if a.severity == "HIGH"]
    medium = [a for a in alerts if a.severity == "MEDIUM"]
    print(f"\nPackets analysed: {len(packets)}")
    print(f"Alerts: {len(alerts)} [HIGH={len(high)} MEDIUM={len(medium)}]")
    json_path = os.path.join(out_dir, "alerts.json")
    with open(json_path, "w", encoding="utf-8") as file:
        json.dump([asdict(a) for a in alerts], file, indent=2)
    csv_path = os.path.join(out_dir, "packet_log.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=ModbusPacket.__dataclass_fields__)
        writer.writeheader()
        writer.writerows(asdict(p) for p in packets)
    print("Saved:", json_path)
    print("Saved:", csv_path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--packets", type=int, default=200)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--results", default="results")
    args = parser.parse_args()
    packets = generate_packet_stream(args.packets, args.seed)
    detector = ModbusDetector(LEGITIMATE_IPS, PLC_IPS)
    detector.analyse(packets)
    print_report(packets, detector.alerts, args.results)


if __name__ == "__main__":
    main()
