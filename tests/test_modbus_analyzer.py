import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "project2_scada_analyzer"
sys.path.insert(0, str(PROJECT))

import modbus_analyzer as modbus


def test_read_packet_round_trip_and_validation():
    raw = modbus.build_raw_modbus(42, 7, 0x03, 12, quantity=10)
    parsed = modbus.parse_modbus_tcp(raw)

    assert parsed["transaction_id"] == 42
    assert parsed["unit_id"] == 7
    assert parsed["function_code"] == 0x03
    assert parsed["register_address"] == 12
    assert parsed["quantity"] == 10

    try:
        modbus.parse_modbus_tcp(b"\x00\x01")
    except ValueError:
        pass
    else:
        raise AssertionError("Truncated MBAP header should fail validation")


def test_generated_stream_is_reproducible():
    first = modbus.generate_packet_stream(50, 7)
    second = modbus.generate_packet_stream(50, 7)
    assert first == second


def test_register_scan_uses_60_second_window():
    detector = modbus.ModbusDetector(modbus.LEGITIMATE_IPS, modbus.PLC_IPS)
    packets = []
    for index in range(16):
        packets.append(modbus.ModbusPacket(
            timestamp=f"2024-06-01 08:00:{index:02d}",
            src_ip=modbus.ATTACKER_IP,
            dst_ip=modbus.PLC_IPS[0],
            transaction_id=index,
            unit_id=1,
            function_code=0x03,
            function_name="Read Holding Registers",
            register_address=index,
            register_value=None,
            is_write=False,
            raw_hex="",
        ))
    detector.analyse(packets)
    assert any(alert.alert_type == "REGISTER_SCAN" for alert in detector.alerts)


def test_multiple_register_packet_round_trip():
    raw = modbus.build_raw_modbus(
        99, 3, 0x10, address=25, value=65535, quantity=2
    )
    parsed = modbus.parse_modbus_tcp(raw)
    assert parsed["function_code"] == 0x10
    assert parsed["register_address"] == 25
    assert parsed["quantity"] == 2
    assert parsed["register_value"] == 65535


def test_multiple_coil_packet_has_valid_byte_count():
    raw = modbus.build_raw_modbus(
        100, 3, 0x0F, address=10, value=1, quantity=9
    )
    parsed = modbus.parse_modbus_tcp(raw)
    assert parsed["function_code"] == 0x0F
    assert parsed["register_address"] == 10
    assert parsed["quantity"] == 9
