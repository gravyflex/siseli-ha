"""Regression coverage for validated telemetry and MQTT availability."""
import base64
import json
import unittest
from unittest import mock

from src.siseli_bridge import core, mqtt


class TestModbusLive(unittest.TestCase):
    def setUp(self):
        self.last_state = dict(core._state.LAST_STATE)
        self.published_keys = set(core._state.PUBLISHED_SENSOR_KEYS)
        self.last_telemetry_ts = core._state.LAST_TELEMETRY_TS
        core.PENDING_MODBUS.clear()
        core.MODBUS_REGISTERS.clear()

    def tearDown(self):
        core.PENDING_MODBUS.clear()
        core.MODBUS_REGISTERS.clear()
        core._state.LAST_STATE.clear()
        core._state.LAST_STATE.update(self.last_state)
        core._state.PUBLISHED_SENSOR_KEYS.clear()
        core._state.PUBLISHED_SENSOR_KEYS.update(self.published_keys)
        core._state.LAST_TELEMETRY_TS = self.last_telemetry_ts

    @staticmethod
    def _with_crc(data: bytes) -> bytes:
        return data + core._modbus_crc(data).to_bytes(2, "little")

    def test_live_register_words_are_low_byte_first(self):
        self.assertEqual(core._decode_live_register(b"\x70\x04"), 1136)
        self.assertEqual(core._decode_live_register(b"\xf5\x01"), 501)
        with self.assertRaises(ValueError):
            core._decode_live_register(b"\x01")

    @mock.patch("src.siseli_bridge.core._persist_modbus_registers")
    @mock.patch("src.siseli_bridge.core.publish_powmr_live_block")
    def test_correlated_4501_block_uses_device_word_order(self, publish, _persist):
        transaction = "Test1234"
        registers = [0, 1136, 501, 0, 0, 267, 100, 0, 17, 1210, 501, 447, 410, 12] + [0] * 31
        request = self._with_crc(bytes.fromhex("05031195002d"))
        request_payload = b"\x00" + json.dumps({
            "t": transaction,
            "b": {"ci": base64.b64encode(request).decode()},
        }).encode()
        core.record_modbus_request(request_payload)

        response = self._with_crc(
            b"\x05\x03\x5a"
            + b"".join(value.to_bytes(2, "little") for value in registers)
        )
        response_payload = b"\x00" + json.dumps({
            "t": transaction,
            "b": {"co": base64.b64encode(response).decode()},
        }).encode()
        core.record_modbus_response(response_payload)

        publish.assert_called_once_with(4501, registers)
        self.assertEqual(core.MODBUS_REGISTERS["0x1196"]["value"], 1136)
        self.assertEqual(core.MODBUS_REGISTERS["0x1197"]["value"], 501)

    @mock.patch("src.siseli_bridge.core.set_local_telemetry_available")
    @mock.patch("src.siseli_bridge.core.publish_powmr_live_block")
    def test_local_gateway_frame_is_independently_validated(self, publish, availability):
        registers = [0, 1136, 501, 0, 0, 267, 100, 0, 17, 1210, 501, 447, 410, 12] + [0] * 31
        frame = self._with_crc(
            b"\x05\x03\x5a"
            + b"".join(value.to_bytes(2, "little") for value in registers)
        )
        payload = json.dumps({
            "transaction": "Test1234",
            "address": 4501,
            "frame": base64.b64encode(frame).decode(),
        }).encode()

        with mock.patch("src.siseli_bridge.core.time.time", return_value=12345.0):
            self.assertTrue(core.accept_local_telemetry_datagram(payload, core.LOCAL_TELEMETRY_SOURCE))
        publish.assert_called_once_with(4501, registers)
        availability.assert_called_once_with(True)
        self.assertEqual(core._state.LAST_TELEMETRY_TS, 12345.0)

        publish.reset_mock()
        damaged = bytearray(frame)
        damaged[10] ^= 1
        rejected = json.dumps({
            "transaction": "Test1234",
            "address": 4501,
            "frame": base64.b64encode(damaged).decode(),
        }).encode()
        self.assertFalse(core.accept_local_telemetry_datagram(rejected, core.LOCAL_TELEMETRY_SOURCE))
        self.assertFalse(core.accept_local_telemetry_datagram(payload, "192.168.0.99"))
        publish.assert_not_called()

    @mock.patch("src.siseli_bridge.core.set_temperature_telemetry_available")
    @mock.patch("src.siseli_bridge.core.publish_powmr_live_block")
    def test_local_companion_block_is_separately_available(self, publish, availability):
        registers = [0] * 16
        registers[7] = 0x0040
        registers[8] = 0x0001
        registers[9] = 2
        registers[11] = 40
        body = b"\x05\x03\x20" + b"".join(value.to_bytes(2, "little") for value in registers)
        frame = self._with_crc(body)
        payload = json.dumps({
            "transaction": "Temp1234",
            "address": 4546,
            "frame": base64.b64encode(frame).decode(),
        }).encode()

        self.assertTrue(core.accept_local_telemetry_datagram(payload, core.LOCAL_TELEMETRY_SOURCE))
        publish.assert_called_once_with(4546, registers)
        availability.assert_called_once_with(True)

    def test_companion_block_decodes_status_and_whole_degree_temperature(self):
        registers = [0] * 16
        registers[7] = 0x0040
        registers[8] = 0x0001
        registers[9] = 2
        registers[11] = 40
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4546, registers)
        grouped.assert_called_once_with({
            "on_battery": True,
            "charger_status": "Active",
            "charger_status_raw": 2,
            "status_flags_4553_raw": 0x0040,
            "status_flags_4554_raw": 0x0001,
            "inverter_temperature_c": 40,
            "strong_charging_voltage_v": 0.0,
            "float_charging_voltage_v": 0.0,
            "low_electric_lock_voltage_v": 0.0,
            "battery_equalization_voltage_v": 0.0,
            "equalization_time": "0 min",
            "equalization_overtime": "0 min",
            "equalization_interval": "0 days",
        })

    def test_main_block_decodes_swapped_power_and_probable_overload(self):
        registers = [0, 1153, 501, 0, 0, 265, 100, 0, 9, 1199, 502, 239, 217, 6, 6, 0x1] + [0] * 29
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertEqual(state["apparent_va"], 239)
        self.assertEqual(state["load_w"], 217)
        self.assertEqual(state["load_power_factor"], 90.8)
        self.assertEqual(state["load_current_a"], 1.99)
        self.assertTrue(state["overload_active"])
        self.assertEqual(state["overload_flag_raw"], 0x1)
        self.assertEqual(state["grid_v"], 115.3)
        self.assertTrue(state["grid_active"])
        self.assertTrue(state["load_enabled"])

    def test_main_block_reports_output_disabled_below_mains_threshold(self):
        registers = [0] * 45
        registers[1] = 1153
        registers[5] = 265
        registers[9] = 350  # 35.0 V output: inverter not feeding the AC bus
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertFalse(state["load_enabled"])
        self.assertTrue(state["grid_active"])

    def test_main_block_ignores_shifted_frame_for_mode_flags(self):
        # Observed ~1 in 4400 reads: the whole block shifts, so AC input reads
        # 145.0 V at 103.4 Hz, output reads 35.9 V at 35.1 Hz and the 24 V bank
        # reads 2.3 V. No mode flag may be derived from such a frame.
        registers = [0] * 45
        registers[1] = 1450
        registers[2] = 1034
        registers[5] = 23
        registers[9] = 359
        registers[10] = 351
        registers[12] = 9
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertNotIn("grid_active", state)
        self.assertNotIn("load_enabled", state)

    def test_main_block_keeps_mode_flags_when_ac_input_is_absent(self):
        # At night the inverter runs from the battery with no AC input, so the
        # grid frequency legitimately reads 0 Hz. That must not be mistaken for
        # a shifted frame.
        registers = [0] * 45
        registers[1] = 0
        registers[2] = 0
        registers[5] = 262
        registers[9] = 1200
        registers[10] = 500
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertFalse(state["grid_active"])
        self.assertTrue(state["load_enabled"])

    def test_single_output_register_derives_load_enabled(self):
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4510, [1199])
        state = grouped.call_args.args[0]
        self.assertTrue(state["load_enabled"])

    def test_main_block_reports_grid_absent_at_night_without_ac(self):
        registers = [0] * 45
        registers[1] = 0  # AC input measured 0.0 V
        registers[12] = 217
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertFalse(state["grid_active"])

    def test_main_block_derives_useful_pv_values(self):
        registers = [0] * 45
        registers[3] = 1000  # 100.0 V
        registers[4] = 500   # 500 W PV
        registers[12] = 217  # 217 W load
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertEqual(state["pv_current_a"], 5.0)
        self.assertEqual(state["pv_surplus_w"], 283)
        self.assertTrue(state["pv_generating"])

    def test_main_block_derives_local_flow_powers(self):
        registers = [0] * 45
        registers[3] = 1561  # 156.1 V PV
        registers[4] = 617   # 617 W PV
        registers[5] = 260   # 26.0 V battery
        registers[7] = 21    # 21 A charging
        registers[8] = 0     # not discharging
        registers[12] = 231  # 231 W load
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertEqual(state["c_battery_charge_power_w"], 546)
        self.assertEqual(state["c_battery_discharge_power_w"], 0)
        self.assertEqual(state["c_grid_import_power_w"], 160)

    @staticmethod
    def _live_block(**overrides):
        """A 4501 frame in inverter mode: output sits above the AC input."""
        registers = [0] * 45
        registers[1] = 1149   # 114.9 V AC input
        registers[2] = 500    # 50.0 Hz
        registers[9] = 1207   # 120.7 V output: inverter supplies the load
        registers[10] = 500   # 50.0 Hz
        registers[5] = 263    # 26.3 V battery
        for index, value in overrides.items():
            registers[int(index[1:])] = value
        return registers

    def _grid_state(self, registers):
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        return grouped.call_args.args[0]

    def test_inverter_mode_suppresses_sub_quantum_residual(self):
        """574 + 0 - 479 - 79 = 16 W on a 26.3 V bank. Discharge current is read
        in whole amps, so the four integer operands can only cancel within one
        battery-voltage step (26 W here); 16 W is that floor showing through."""
        state = self._grid_state(
            self._live_block(r4=479, r8=3, r12=574)
        )
        self.assertEqual(state["c_grid_import_power_w"], 0)

    def test_inverter_mode_keeps_a_residual_above_the_quantum(self):
        """Real charging from the AC input while the inverter supplies the load
        is hundreds of watts; it must not be swallowed with the noise."""
        state = self._grid_state(
            self._live_block(r4=300, r7=20, r12=600)
        )
        self.assertEqual(state["c_grid_import_power_w"], 826)

    def test_bypass_mode_keeps_a_small_import(self):
        """When the utility feeds the load directly, output tracks the AC input
        exactly and a small residual is a real small import, not noise."""
        # 330 + 0 - 320 - 0 = 10 W: far below the 26 W inverter-mode quantum, so
        # only the bypass check keeps it.
        registers = self._live_block(r4=320, r8=0, r12=330)
        registers[1] = 1142   # 114.2 V AC input
        registers[9] = 1142   # 114.2 V output: bypassed
        state = self._grid_state(registers)
        self.assertEqual(state["c_grid_import_power_w"], 10)

    def test_deadband_scales_with_battery_voltage(self):
        """The band is a multiple of the measured bank voltage, so a 48 V pack has
        twice the 24 V floor. 160 W sits outside the 26.3 V band and inside the
        52.6 V one, which a fixed watt threshold could not express."""
        registers = self._live_block(r4=414, r8=0, r12=574)   # 160 W
        registers[5] = 526    # 52.6 V bank: band is 210 W
        state = self._grid_state(registers)
        self.assertEqual(state["c_grid_import_power_w"], 0)

        registers[5] = 263    # 26.3 V bank: band is 105 W, so 160 W survives
        self.assertEqual(
            self._grid_state(registers)["c_grid_import_power_w"], 160
        )

    def test_deadband_covers_the_measured_noise_ceiling(self):
        """103 W was the highest residual in six days of frames on a 26.3 V bank,
        i.e. 3.9 steps. The band must still hold it while a 24 V pack uses the
        same constant."""
        registers = self._live_block(r4=471, r8=0, r12=574)   # 103 W
        state = self._grid_state(registers)
        self.assertEqual(state["c_grid_import_power_w"], 0)

    def test_deadband_keeps_real_grid_charging_in_inverter_mode(self):
        """In inverter mode the AC input only ever feeds the charger, and that
        draw is hundreds of watts — far outside the band."""
        state = self._grid_state(self._live_block(r4=300, r7=20, r12=900))
        self.assertEqual(state["c_grid_import_power_w"], 1126)

    def test_implausible_frame_does_not_apply_the_deadband(self):
        """A shifted frame's fields are all wrong, so the residual is meaningless
        in either direction; the guard must not read as a legitimate zero."""
        registers = self._live_block(r4=100, r8=3, r12=9)
        registers[2] = 1034   # 103.4 Hz: the shifted-frame signature
        state = self._grid_state(registers)
        self.assertNotIn("c_grid_import_power_w", state)

    def test_main_block_reports_zero_pv_derivatives_at_night(self):
        registers = [0] * 45
        registers[12] = 217
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertEqual(state["pv_current_a"], 0.0)
        self.assertEqual(state["pv_surplus_w"], 0)
        self.assertFalse(state["pv_generating"])

    def test_main_block_decodes_read_only_lcd_program_values(self):
        registers = [0] * 45
        registers[34:45] = [0x0145, 2, 2, 0, 2, 0, 80, 120, 40, 240, 270]
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4501, registers)
        state = grouped.call_args.args[0]
        self.assertEqual(state["working_mode"], "SBU priority")
        self.assertEqual(state["charging_priority_order"], "Only Solar (OSO)")
        self.assertEqual(state["mains_input_range"], "Appliances (90-280 VAC)")
        self.assertEqual(state["battery_type"], "User-defined")
        self.assertEqual(state["maximum_total_charging_current_a"], 80)
        self.assertEqual(state["output_set_voltage"], 120)
        self.assertEqual(state["return_to_mains_mode_voltage_v"], 24.0)
        self.assertEqual(state["return_to_battery_mode_voltage_v"], 27.0)
        self.assertEqual(state["buzzer_function"], "On")
        self.assertEqual(state["overload_restart_function"], "Off")
        self.assertEqual(state["record_fault_code"], "On")

    def test_p16_uses_powmr_three_mode_charger_source_enum(self):
        expected = {
            0: "Solar first (CSO)",
            1: "Solar and Utility (SNU)",
            2: "Only Solar (OSO)",
        }
        for raw_value, label in expected.items():
            registers = [0] * 45
            registers[35] = raw_value
            with self.subTest(raw_value=raw_value), \
                 mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
                 mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
                core.publish_powmr_live_block(4501, registers)
            self.assertEqual(grouped.call_args.args[0]["charging_priority_order"], label)

    def test_companion_block_decodes_read_only_battery_program_values(self):
        registers = [288, 270, 220, 292, 60, 120, 30, 1137, 7, 10, 0, 35, 0, 0, 5, 1]
        with mock.patch("src.siseli_bridge.core.publish_grouped_state") as grouped, \
             mock.patch("src.siseli_bridge.core.publish_sensor_discovery"):
            core.publish_powmr_live_block(4546, registers)
        state = grouped.call_args.args[0]
        self.assertEqual(state["strong_charging_voltage_v"], 28.8)
        self.assertEqual(state["float_charging_voltage_v"], 27.0)
        self.assertEqual(state["low_electric_lock_voltage_v"], 22.0)
        self.assertEqual(state["battery_equalization_voltage_v"], 29.2)
        self.assertEqual(state["equalization_time"], "60 min")
        self.assertEqual(state["equalization_overtime"], "120 min")
        self.assertEqual(state["equalization_interval"], "30 days")

    @mock.patch("src.siseli_bridge.core.set_local_telemetry_available")
    def test_local_gateway_can_only_report_offline_status(self, availability):
        offline = json.dumps({"kind": "status", "available": False}).encode()
        online = json.dumps({"kind": "status", "available": True}).encode()
        self.assertTrue(core.accept_local_telemetry_datagram(offline, core.LOCAL_TELEMETRY_SOURCE))
        self.assertFalse(core.accept_local_telemetry_datagram(online, core.LOCAL_TELEMETRY_SOURCE))
        availability.assert_called_once_with(False)

    def test_live_sensor_discovery_requires_bridge_and_local_availability(self):
        with mock.patch.object(mqtt.client, "publish") as publish:
            mqtt.publish_sensor_discovery("grid_v")
        discovery = json.loads(publish.call_args.args[1])
        self.assertEqual(discovery["availability_mode"], "all")
        self.assertEqual(len(discovery["availability"]), 2)
        self.assertEqual(
            discovery["availability"][1]["topic"],
            mqtt.LOCAL_TELEMETRY_AVAILABILITY_TOPIC,
        )
        self.assertNotIn("availability_topic", discovery)

    def test_temperature_discovery_uses_separate_availability(self):
        with mock.patch.object(mqtt.client, "publish") as publish:
            mqtt.publish_sensor_discovery("inverter_temperature_c")
        discovery = json.loads(publish.call_args.args[1])
        self.assertEqual(
            discovery["availability"][1]["topic"],
            mqtt.TEMPERATURE_TELEMETRY_AVAILABILITY_TOPIC,
        )

    def test_overload_discovery_is_binary_problem_entity(self):
        with mock.patch.object(mqtt.client, "publish") as publish:
            mqtt.publish_sensor_discovery("overload_active")
        topic, raw = publish.call_args.args[:2]
        discovery = json.loads(raw)
        self.assertIn("/binary_sensor/", topic)
        self.assertEqual(discovery["device_class"], "problem")
        self.assertEqual(discovery["payload_on"], "ON")

    def test_pv_generating_discovery_is_binary_entity(self):
        with mock.patch.object(mqtt.client, "publish") as publish:
            mqtt.publish_sensor_discovery("pv_generating")
        topic, raw = publish.call_args.args[:2]
        discovery = json.loads(raw)
        self.assertIn("/binary_sensor/", topic)
        self.assertEqual(discovery["payload_on"], "ON")
        self.assertEqual(
            discovery["availability"][1]["topic"],
            mqtt.LOCAL_TELEMETRY_AVAILABILITY_TOPIC,
        )

    def test_discovery_clears_entities_without_validated_values(self):
        core._state.LAST_STATE.clear()
        core._state.LAST_STATE.update({
            "grid_v": 113.7,
            "float_charging_voltage_v": None,
        })
        core._state.PUBLISHED_SENSOR_KEYS.clear()
        with mock.patch.object(mqtt.client, "publish") as publish:
            mqtt.publish_discovery()

        calls = {call.args[0]: call.args[1] for call in publish.call_args_list}
        self.assertTrue(calls[mqtt.discovery_topic_for_key("grid_v")])
        self.assertEqual(
            calls[mqtt.discovery_topic_for_key("float_charging_voltage_v")],
            "",
        )
        self.assertIn("grid_v", core._state.PUBLISHED_SENSOR_KEYS)
        self.assertNotIn(
            "float_charging_voltage_v", core._state.PUBLISHED_SENSOR_KEYS
        )

    def test_grouped_state_omits_null_fields(self):
        core._state.LAST_STATE.clear()
        core._state.LAST_STATE.update({"grid_v": 113.7, "grid_hz": None})
        with mock.patch.object(mqtt.client, "publish") as publish:
            mqtt.publish_grouped_state({"grid_v": 113.7, "grid_hz": None})
        self.assertEqual(publish.call_count, 1)
        payload = json.loads(publish.call_args.args[1])
        self.assertEqual(payload, {"grid_v": 113.7})

    def test_grouped_state_keeps_cached_keys_on_partial_update(self):
        core._state.LAST_STATE.clear()
        core._state.LAST_STATE.update({
            "working_mode": "SBU priority",
            "float_charging_voltage_v": 27.0,
        })
        with mock.patch.object(mqtt.client, "publish") as publish:
            mqtt.publish_grouped_state({"float_charging_voltage_v": 27.0})
        payload = json.loads(publish.call_args.args[1])
        self.assertEqual(payload["working_mode"], "SBU priority")
        self.assertEqual(payload["float_charging_voltage_v"], 27.0)


if __name__ == "__main__":
    unittest.main()
