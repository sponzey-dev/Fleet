"""Only versioned numeric owner probes may enter measurement evidence."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).parent))
from fleet_load.probes import parse_probe
from fleet_load.contract import ContractError


class ProbeTests(unittest.TestCase):
    def test_only_numeric_whitelisted_events_and_ansi_are_accepted(self):
        line = '\x1b[34mDEBUG\x1b[0m fleet::load: controller_store_timing wait_us=123 hold_us=456'
        self.assertEqual(parse_probe(line), dict(event='controller_store_timing', wait_us=123, hold_us=456))
        self.assertIsNone(parse_probe('unrelated diagnostic raw-canary'))
        self.assertIsNone(parse_probe('job stdout controller_store_timing wait_us=123 hold_us=456'))
        for line in ('DEBUG fleet::load: controller_store_timing wait_us=-1 hold_us=1',
                     'DEBUG fleet::load: controller_store_timing wait_us=1 hold_us=2 secret=canary',
                     'DEBUG fleet::load: controller_store_timing wait_us=1',
                     'DEBUG fleet::load: agent_journal_timing_unavailable'):
            with self.assertRaises(ContractError):
                parse_probe(line)


if __name__ == '__main__':
    unittest.main()
