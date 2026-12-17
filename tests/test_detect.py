"""Tests for the ICS detection engine."""

import time

from forge.detect.engine import DetectionEngine
from forge.monitor.capture import TrafficMonitor, Transaction


def make_tx(**kwargs) -> Transaction:
    defaults = {
        "src_ip": "10.0.10.99",
        "src_port": 45000,
        "unit_id": 1,
        "function_code": 0x03,
        "is_write": False,
        "is_read": True,
        "address": 0,
        "value": None,
        "time": time.time(),
    }
    defaults.update(kwargs)
    return Transaction(**defaults)


def test_unauthorized_write():
    monitor = TrafficMonitor(hmi_ip="10.0.10.50")
    engine = DetectionEngine(monitor, hmi_ip="10.0.10.50")

    tx = make_tx(is_write=True, is_read=False, function_code=0x05)
    alerts = engine.evaluate(tx)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "ICS-001"
    assert alerts[0].mitre_id == "T0855"


def test_hmi_write_not_flagged():
    monitor = TrafficMonitor(hmi_ip="10.0.10.50")
    engine = DetectionEngine(monitor, hmi_ip="10.0.10.50")

    tx = make_tx(src_ip="10.0.10.50", is_write=True, is_read=False, function_code=0x05)
    alerts = engine.evaluate(tx)
    assert len(alerts) == 0


def test_dangerous_setpoint():
    monitor = TrafficMonitor(hmi_ip="10.0.10.50")
    engine = DetectionEngine(monitor, hmi_ip="10.0.10.50")

    tx = make_tx(is_write=True, function_code=0x06, address=2, value=100)
    alerts = engine.evaluate(tx)
    rule_ids = [a.rule_id for a in alerts]
    assert "ICS-003" in rule_ids


def test_estop_manipulation():
    monitor = TrafficMonitor(hmi_ip="10.0.10.50")
    engine = DetectionEngine(monitor, hmi_ip="10.0.10.50")

    tx = make_tx(is_write=True, function_code=0x05, address=3)
    alerts = engine.evaluate(tx)
    rule_ids = [a.rule_id for a in alerts]
    assert "ICS-004" in rule_ids
    assert any(a.mitre_id == "T0816" for a in alerts)


def test_flooding():
    monitor = TrafficMonitor(hmi_ip="10.0.10.50")
    engine = DetectionEngine(monitor, hmi_ip="10.0.10.50")

    # Simulate high rate
    now = time.time()
    for i in range(60):
        monitor._rate["10.0.10.99"].append(now - i * 0.1)

    tx = make_tx(time=now)
    alerts = engine.evaluate(tx)
    rule_ids = [a.rule_id for a in alerts]
    assert "ICS-005" in rule_ids


def _frame(fc: int, data: bytes):
    from forge.protocol.modbus import Frame, MBAPHeader

    return Frame(MBAPHeader(1, 0, len(data) + 2, 1), fc, data)


def _write_multiple_registers(address: int, values: list[int]) -> bytes:
    import struct

    return struct.pack(">HHB", address, len(values), len(values) * 2) + struct.pack(
        f">{len(values)}H", *values
    )


def _write_multiple_coils(address: int, bits: list[bool]) -> bytes:
    import struct

    packed = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        if bit:
            packed[i // 8] |= 1 << (i % 8)
    return struct.pack(">HHB", address, len(bits), len(packed)) + bytes(packed)


def _evaluate(frame, src_ip="10.0.10.99"):
    monitor = TrafficMonitor(hmi_ip="10.0.10.50")
    engine = DetectionEngine(monitor, hmi_ip="10.0.10.50")
    return engine.evaluate(monitor.on_frame(src_ip, 45000, frame))


def test_write_multiple_registers_dangerous_setpoint():
    # FC 0x10 starting at address 1 writes registers 1 and 2; register 2 is the
    # tank high threshold and 100 is above the safe maximum.
    frame = _frame(0x10, _write_multiple_registers(1, [50, 100]))
    titles = [a.title for a in _evaluate(frame) if a.rule_id == "ICS-003"]
    assert "Dangerous setpoint: tank high threshold" in titles


def test_write_multiple_registers_safe_values_not_flagged_as_setpoint():
    frame = _frame(0x10, _write_multiple_registers(2, [90]))
    assert not [a for a in _evaluate(frame) if a.rule_id == "ICS-003"]


def test_write_multiple_registers_does_not_use_quantity_as_value():
    # One register written with the safe value 50. The quantity field is 1,
    # which must not be mistaken for the written value.
    frame = _frame(0x10, _write_multiple_registers(3, [50]))
    assert not [a for a in _evaluate(frame) if a.rule_id == "ICS-003"]


def test_write_multiple_coils_covering_estop_is_flagged():
    # FC 0x0F starting at coil 2 writes coils 2, 3 and 4; coil 3 is the e-stop.
    frame = _frame(0x0F, _write_multiple_coils(2, [True, False, True]))
    assert "ICS-004" in [a.rule_id for a in _evaluate(frame)]


def test_write_multiple_coils_not_covering_estop_not_flagged():
    frame = _frame(0x0F, _write_multiple_coils(4, [True, True]))
    assert "ICS-004" not in [a.rule_id for a in _evaluate(frame)]


def test_hmi_write_multiple_coils_covering_estop_not_flagged():
    frame = _frame(0x0F, _write_multiple_coils(3, [True]))
    assert "ICS-004" not in [a.rule_id for a in _evaluate(frame, src_ip="10.0.10.50")]


# The PLC keeps its chlorine setpoint in holding register 4, scaled 0-100 for
# 0-10 mg/L (see the register map in forge/simulator/process.py).


def _chlorine_alerts(value: int):
    monitor = TrafficMonitor(hmi_ip="10.0.10.50")
    engine = DetectionEngine(monitor, hmi_ip="10.0.10.50")
    tx = make_tx(is_write=True, is_read=False, function_code=0x06, address=4, value=value)
    return [a for a in engine.evaluate(tx) if a.rule_id == "ICS-003"]


def test_chlorine_overdose_setpoint_flagged():
    # 100 is 10 mg/L, above the 8 mg/L safe maximum.
    alerts = _chlorine_alerts(100)
    assert len(alerts) == 1
    assert "chlorine overdose" in alerts[0].title


def test_chlorine_underdose_setpoint_flagged():
    # 1 is 0.1 mg/L, below the 0.2 mg/L minimum residual.
    alerts = _chlorine_alerts(1)
    assert len(alerts) == 1
    assert "under-dose" in alerts[0].title


def test_normal_chlorine_setpoint_not_flagged():
    assert _chlorine_alerts(30) == []  # the plant default, 3 mg/L
    assert _chlorine_alerts(80) == []  # exactly the safe maximum
