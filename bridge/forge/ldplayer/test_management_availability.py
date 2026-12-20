"""Probe only fixture-owned journals, never the installed emulator."""
import os
from pathlib import Path
import sys
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows LDPlayer file locks")
class ManagementAvailability(unittest.TestCase):
    def test_lock_does_not_create_rewrite_or_take_over_state(self):
        import msvcrt
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        try:
            from ldplayer.observe import management_lane
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as where:
            state = Path(where)
            self.assertEqual(management_lane(state), "unknown")
            self.assertEqual(list(state.iterdir()), [])
            lock = state / "runtime.lock"
            lock.write_bytes(b"\0")
            self.assertEqual(management_lane(state), "none")
            with lock.open("r+b") as owner:
                msvcrt.locking(owner.fileno(), msvcrt.LK_NBLCK, 1)
                try:
                    self.assertEqual(management_lane(state), "unknown")
                finally:
                    msvcrt.locking(owner.fileno(), msvcrt.LK_UNLCK, 1)
            pending = state / "runtime.pending.json"
            pending.write_bytes(b"{")
            self.assertEqual(management_lane(state), "pending")
            self.assertEqual(pending.read_bytes(), b"{")
            self.assertEqual(lock.read_bytes(), b"\0")


if __name__ == "__main__":
    unittest.main()
