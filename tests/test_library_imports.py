"""Synthetic regression tests for portable recovered tools."""
import tempfile
from pathlib import Path
import unittest
from datetime import datetime, timezone
from library_tools import named_event_stamp, device_event_monitor, crash_traffic_correlate, run_logger_v1, run_logger_v2


class RecoveryTests(unittest.TestCase):
    def test_stamp(self):
        record=named_event_stamp.stamp("test","notes",datetime(2026,1,1,tzinfo=timezone.utc))
        self.assertEqual(len(record["sha256_hash"]),64)
        self.assertEqual(record["name"],"test")

    def test_marker_and_correlation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"events.jsonl"
            monitor=device_event_monitor.Monitor(p);monitor.mark("test")
            rows=crash_traffic_correlate.read(p)
            t=rows[0]["epoch_ms"]
            report=crash_traffic_correlate.correlate([{"ts_epoch_ms":t-100,"host":"example.invalid","tags":["TEST"],"request_bytes":12}],rows)
            self.assertEqual(report["windows"][0]["requests"],1)
            self.assertEqual(report["windows"][0]["request_bytes"],12)

    def test_logger_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            for module in (run_logger_v1,run_logger_v2):
                p=str(Path(tmp)/(module.__name__.split(".")[-1]+".jsonl"))
                module.log_run(prompt="test",response="synthetic",log_file=p)
                self.assertEqual(module.verify_log(p)["ok"],1)


if __name__=="__main__":unittest.main()
