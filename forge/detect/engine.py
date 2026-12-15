"""ICS threat detection engine with MITRE ATT&CK for ICS mapping.

Each rule inspects Modbus transactions and/or process state and yields
alerts when it matches.  Rules are plain functions registered in a list
so they are easy to extend.

MITRE ATT&CK for ICS techniques referenced:
    T0846  Remote System Discovery
    T0855  Unauthorized Command Message
    T0836  Modify Parameter
    T0816  Device Restart/Shutdown
    T0831  Manipulation of Control
    T0814  Denial of Service
    T0806  Brute Force I/O
"""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import replace
from typing import TYPE_CHECKING

from forge.events import Alert

if TYPE_CHECKING:
    from forge.monitor.capture import TrafficMonitor, Transaction


# Safe operating limits
SAFE_TANK_HIGH = 95
SAFE_TANK_LOW = 5
SAFE_CHLORINE_HIGH = 800  # register value, 8.00 mg/L

SAFE_CHLORINE_LOW = 20   # register value, 0.20 mg/L minimum residual
SAFE_PUMP_SPEED_MAX = 1750  # RPM, above this indicates runaway condition
SAFE_PRESSURE_MAX = 120     # PSI, maximum safe line pressure
SAFE_FLOW_RATE_MAX = 2500   # L/min, above this indicates an unsafe flow condition
SAFE_VALVE_POSITION_MAX = 100  # percent open, above this is an invalid register write
SAFE_VALVE_POSITION_MIN = 0    # percent open, below this is an invalid register write
SAFE_PH_MIN = 65   # register value ×10: pH 6.5 minimum (below this is corrosive)
SAFE_PH_MAX = 85   # register value ×10: pH 8.5 maximum (above this reduces chlorine efficacy)
SAFE_TURBIDITY_MAX = 1000  # NTU; above this particulates shield pathogens from chlorination
SAFE_TEMP_MIN = 0    # °C, below this indicates sensor fault or freezing condition
SAFE_TEMP_MAX = 100  # °C, above this indicates dangerous overheating
RATE_THRESHOLD = 5.0  # requests/sec considered flooding
SCAN_THRESHOLD = 5    # unique unit IDs in 10 seconds = recon
COIL_BRUTE_THRESHOLD = 8  # coil writes in 5 seconds = brute force (T0806)

# Modbus register addresses for setpoint rules
ADDR_ESTOP_COIL = 3
ADDR_TANK_HIGH_SETPOINT = 2
ADDR_TANK_LOW_SETPOINT = 3
ADDR_PUMP_SPEED_SETPOINT = 4
ADDR_PRESSURE_SETPOINT = 5
ADDR_CHLORINE_SETPOINT = 6
ADDR_FLOW_RATE_SETPOINT = 7
ADDR_VALVE_POSITION_SETPOINT = 8
ADDR_PH_SETPOINT = 9
ADDR_TURBIDITY_SETPOINT = 10
ADDR_TEMPERATURE_SETPOINT = 11


class DetectionEngine:
    """Evaluates traffic against ICS-specific detection rules."""

    def __init__(self, monitor: TrafficMonitor, hmi_ip: str = "127.0.0.1") -> None:
        self.monitor = monitor
        self.hmi_ip = hmi_ip
        self._seen_scans: dict[str, set[int]] = defaultdict(set)
        self._scan_window: dict[str, float] = {}
        self._coil_toggles: dict[str, list[float]] = defaultdict(list)

    def evaluate(self, tx: Transaction) -> list[Alert]:
        """Run all rules against a transaction. Returns any alerts raised."""
        alerts: list[Alert] = []

        alerts.extend(self._rule_unauthorized_write(tx))
        alerts.extend(self._rule_recon_scan(tx))
        alerts.extend(self._rule_dangerous_setpoint(tx))
        alerts.extend(self._rule_estop_manipulation(tx))
        alerts.extend(self._rule_flooding(tx))
        alerts.extend(self._rule_coil_brute_force(tx))

        return alerts

    def _rule_unauthorized_write(self, tx: Transaction) -> list[Alert]:
        """Write from an IP that is not the HMI."""
        if not tx.is_write:
            return []
        if tx.src_ip == self.hmi_ip:
            return []
        return [Alert(
            rule_id="ICS-001",
            title="Unauthorized Modbus write",
            severity="critical",
            src_ip=tx.src_ip,
            detail=f"Write FC={tx.function_code} to address {tx.address} from non-HMI source",
            mitre_id="T0855",
            mitre_tactic="Impair Process Control",
        )]

    def _rule_recon_scan(self, tx: Transaction) -> list[Alert]:
        """Rapid scanning of multiple unit IDs from one source."""
        now = tx.time
        ip = tx.src_ip
        if ip == self.hmi_ip:
            return []

        last = self._scan_window.get(ip, 0)
        if now - last > 10:
            self._seen_scans[ip] = set()
            self._scan_window[ip] = now

        self._seen_scans[ip].add(tx.unit_id)

        if len(self._seen_scans[ip]) >= SCAN_THRESHOLD:
            self._seen_scans[ip] = set()
            return [Alert(
                rule_id="ICS-002",
                title="Modbus reconnaissance scan",
                severity="high",
                src_ip=ip,
                detail=f"Scanned {SCAN_THRESHOLD}+ unit IDs within 10 seconds",
                mitre_id="T0846",
                mitre_tactic="Discovery",
            )]
        return []

    def _rule_dangerous_setpoint(self, tx: Transaction) -> list[Alert]:
        """Write that pushes a setpoint outside safe operating range."""
        if tx.function_code == 0x10 and tx.address is not None:
            # Write multiple registers: check each register as if it had been
            # written on its own with function code 0x06.
            alerts: list[Alert] = []
            for offset, reg_value in enumerate(tx.values):
                single = replace(
                    tx, function_code=0x06, address=tx.address + offset, value=reg_value
                )
                alerts.extend(self._rule_dangerous_setpoint(single))
            return alerts
        if not tx.is_write or tx.address is None or tx.value is None:
            return []
        if tx.function_code == 0x06:  # write single register
            if tx.address == ADDR_TANK_HIGH_SETPOINT and tx.value > SAFE_TANK_HIGH:
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: tank high threshold",
                    severity="critical",
                    src_ip=tx.src_ip,
                    detail=f"Tank high threshold set to {tx.value}% (safe max {SAFE_TANK_HIGH}%)",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_TANK_LOW_SETPOINT and tx.value < SAFE_TANK_LOW:
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: tank low threshold",
                    severity="critical",
                    src_ip=tx.src_ip,
                    detail=f"Tank low threshold set to {tx.value}% (safe min {SAFE_TANK_LOW}%)",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_PUMP_SPEED_SETPOINT and tx.value > SAFE_PUMP_SPEED_MAX:
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: pump speed runaway",
                    severity="high",
                    src_ip=tx.src_ip,
                    detail=f"Pump speed setpoint {tx.value} RPM exceeds safe max {SAFE_PUMP_SPEED_MAX} RPM",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_PRESSURE_SETPOINT and tx.value > SAFE_PRESSURE_MAX:
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: line pressure exceeded",
                    severity="high",
                    src_ip=tx.src_ip,
                    detail=f"Pressure setpoint {tx.value} PSI exceeds safe max {SAFE_PRESSURE_MAX} PSI",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_CHLORINE_SETPOINT and tx.value > SAFE_CHLORINE_HIGH:
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: chlorine overdose",
                    severity="critical",
                    src_ip=tx.src_ip,
                    detail=f"Chlorine setpoint {tx.value} exceeds safe max {SAFE_CHLORINE_HIGH} (8.00 mg/L)",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_CHLORINE_SETPOINT and tx.value < SAFE_CHLORINE_LOW:
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: chlorine under-dose",
                    severity="high",
                    src_ip=tx.src_ip,
                    detail=f"Chlorine setpoint {tx.value} below safe minimum {SAFE_CHLORINE_LOW} (0.20 mg/L residual)",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_FLOW_RATE_SETPOINT and tx.value > SAFE_FLOW_RATE_MAX:
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: flow rate exceeded",
                    severity="high",
                    src_ip=tx.src_ip,
                    detail=f"Flow rate setpoint {tx.value} L/min exceeds safe max {SAFE_FLOW_RATE_MAX} L/min",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_VALVE_POSITION_SETPOINT and not (SAFE_VALVE_POSITION_MIN <= tx.value <= SAFE_VALVE_POSITION_MAX):
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: invalid valve position",
                    severity="high",
                    src_ip=tx.src_ip,
                    detail=f"Valve position setpoint {tx.value}% is outside valid range {SAFE_VALVE_POSITION_MIN}%–{SAFE_VALVE_POSITION_MAX}%",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_PH_SETPOINT and not (SAFE_PH_MIN <= tx.value <= SAFE_PH_MAX):
                ph = tx.value / 10
                lo, hi = SAFE_PH_MIN / 10, SAFE_PH_MAX / 10
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: pH outside safe range",
                    severity="high",
                    src_ip=tx.src_ip,
                    detail=f"pH setpoint {ph:.1f} is outside safe range {lo}–{hi}",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_TURBIDITY_SETPOINT and tx.value > SAFE_TURBIDITY_MAX:
                return [Alert(
                    rule_id="ICS-003",
                    title="Dangerous setpoint: turbidity exceeded",
                    severity="high",
                    src_ip=tx.src_ip,
                    detail=f"Turbidity setpoint {tx.value} NTU exceeds safe max {SAFE_TURBIDITY_MAX} NTU",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
            if tx.address == ADDR_TEMPERATURE_SETPOINT and not (SAFE_TEMP_MIN <= tx.value <= SAFE_TEMP_MAX):
                return [Alert(
                    rule_id="ICS-007",
                    title="Dangerous setpoint: temperature out of range",
                    severity="high",
                    src_ip=tx.src_ip,
                    detail=f"Temperature setpoint {tx.value}°C is outside safe range {SAFE_TEMP_MIN}–{SAFE_TEMP_MAX}°C",
                    mitre_id="T0836",
                    mitre_tactic="Impair Process Control",
                )]
        return []

    def _rule_estop_manipulation(self, tx: Transaction) -> list[Alert]:
        """Emergency stop coil toggled by non-HMI source."""
        if not tx.is_write:
            return []
        if tx.src_ip == self.hmi_ip or tx.address is None:
            return []
        writes_estop = (
            tx.function_code == 0x05 and tx.address == ADDR_ESTOP_COIL
        ) or (
            tx.function_code == 0x0F
            and tx.quantity is not None
            and tx.address <= ADDR_ESTOP_COIL < tx.address + tx.quantity
        )
        if writes_estop:
            return [Alert(
                rule_id="ICS-004",
                title="Emergency stop manipulation",
                severity="critical",
                src_ip=tx.src_ip,
                detail="E-stop coil written by unauthorized source",
                mitre_id="T0816",
                mitre_tactic="Inhibit Response Function",
            )]
        return []

    def _rule_flooding(self, tx: Transaction) -> list[Alert]:
        """Excessive Modbus request rate from a single IP."""
        rate = self.monitor.request_rate(tx.src_ip)
        if rate > RATE_THRESHOLD and tx.src_ip != self.hmi_ip:
            return [Alert(
                rule_id="ICS-005",
                title="Modbus flooding",
                severity="high",
                src_ip=tx.src_ip,
                detail=f"{rate:.1f} req/s exceeds threshold of {RATE_THRESHOLD} req/s",
                mitre_id="T0814",
                mitre_tactic="Inhibit Response Function",
            )]
        return []

    def _rule_coil_brute_force(self, tx: Transaction) -> list[Alert]:
        """Rapid toggling of coils (brute forcing actuator states)."""
        if tx.function_code != 0x05:
            return []
        ip = tx.src_ip
        if ip == self.hmi_ip:
            return []

        now = tx.time
        self._coil_toggles[ip].append(now)
        recent = [t for t in self._coil_toggles[ip] if now - t < 5]
        self._coil_toggles[ip] = recent

        if len(recent) >= COIL_BRUTE_THRESHOLD:
            self._coil_toggles[ip] = []
            return [Alert(
                rule_id="ICS-006",
                title="Coil brute force",
                severity="high",
                src_ip=tx.src_ip,
                detail=f"{len(recent)} coil writes in 5 seconds",
                mitre_id="T0806",
                mitre_tactic="Impair Process Control",
            )]
        return []
