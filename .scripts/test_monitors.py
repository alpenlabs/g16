"""Run with python3 .scripts/test_monitors.py. No running circuit required."""
import contextlib
import io
import unittest
from unittest.mock import patch

import garble_monitor
import gates_monitor

EMITTED = 27_553_164_541


class MonitorTests(unittest.TestCase):
    def test_emitted_target(self):
        for module in (garble_monitor, gates_monitor):
            with patch("sys.argv", ["monitor"]), patch.object(module, "tail_file") as tail:
                module.main()
                self.assertEqual(tail.call_args.args[1], EMITTED)

    def test_stalled_instance_is_incomplete(self):
        samples = [gates_monitor.Sample(1, 27_450_000_000, 0, "garbling"),
                   gates_monitor.Sample(12, EMITTED, 1, "garbling")]
        completed = {}
        with contextlib.redirect_stdout(io.StringIO()) as log:
            gates_monitor.print_status(samples, EMITTED, 30, completed, {})
        self.assertIn("STALLED", log.getvalue())
        self.assertEqual(completed, {1: 12})

    def test_phase_names(self):
        for phase in ("garble", "regarble"):
            result = garble_monitor.check_phase_completion(f"{phase[:-1]}ing: in 2s")
            self.assertEqual(result, (phase, 2.0))


if __name__ == "__main__":
    unittest.main()
