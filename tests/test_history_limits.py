"""The monitor and the alert bus must not grow without bound under traffic."""

from forge.events import Alert, EventBus
from forge.monitor.capture import TrafficMonitor
from forge.protocol.modbus import MBAPHeader, Frame


MAX_TRANSACTIONS = 10_000
MAX_ALERTS = 1_000


def _frame() -> Frame:
    return Frame(MBAPHeader(1, 0, 6, 1), 0x03, b"\x00\x00\x00\x01")


def _alert() -> Alert:
    return Alert(
        rule_id="ICS-005", title="Modbus flooding", severity="high",
        src_ip="10.0.10.99", detail="flood", mitre_id="T0814",
        mitre_tactic="Inhibit Response Function",
    )


def test_transaction_history_is_capped():
    monitor = TrafficMonitor()
    for _ in range(MAX_TRANSACTIONS + 500):
        monitor.on_frame("10.0.10.99", 45000, _frame())
    assert len(monitor.transactions) == MAX_TRANSACTIONS


def test_alert_history_is_capped_but_total_keeps_counting():
    bus = EventBus()
    for _ in range(MAX_ALERTS + 50):
        bus.publish(_alert())
    assert len(bus.alerts) == MAX_ALERTS
    assert bus.alert_count == MAX_ALERTS + 50
