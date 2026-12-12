"""An offline observation can settle activity, never prove guest readiness."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ldplayer.recovery import preparation_outcome, stopped


def instance(state=0):
    return {"index": 6, "physicalGeneration": "a" * 64, "machineUuid": "test-uuid",
            "identityEvidence": {"runtimeState": state}, "androidStarted": state == 1,
            "runtime": {"playerPid": 12 if state else None, "playerStartTicks": "98" if state else None,
                        "vmPid": 21 if state == 1 else None, "vmStartTicks": "99" if state == 1 else None}}


class PreparationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.pending = {"operation": "forge_prepare_ldplayer_environment", "index": 6, "state": "pending",
                        "parameters": {"index": 6, "expected_generation": "a" * 64}, "before": instance(2)}

    def outcome(self, observed, configured=True, listener=False):
        return preparation_outcome(self.pending, observed, configured, listener)

    def test_started_then_stopped_never_reports_online_success(self):
        for listener in [True, False]:
            self.assertEqual(self.outcome(instance(), listener=listener), "interrupted")
        self.assertEqual(self.outcome(instance(), configured=False), "pending")

    def test_stopped_configuration_is_a_separate_outcome(self):
        self.pending["before"] = instance()
        self.assertEqual(self.outcome(instance()), "configuration_only")
        self.assertEqual(self.outcome(instance(1), listener=True), "pending")

    def test_missing_or_stale_identity_never_settles(self):
        for key, value in [("index", 5), ("physicalGeneration", "b" * 64), ("machineUuid", "other")]:
            self.assertEqual(self.outcome({**instance(), key: value}), "pending")
            bad = deepcopy(self.pending)
            bad["before"][key] = value
            self.assertEqual(preparation_outcome(bad, instance(), True, True), "pending")

    def test_no_pid_reuse_or_stale_vm_confirmation(self):
        self.pending["before"] = instance(1)
        for key in ("playerPid", "playerStartTicks", "vmPid", "vmStartTicks"):
            after = instance(1)
            after["runtime"][key] = None if key.endswith("Pid") else "100"
            self.assertEqual(self.outcome(after, listener=True), "pending")
        self.assertEqual(self.outcome(instance(1), listener=False), "pending")
        self.assertEqual(self.outcome(instance(1), listener=True), "observed")

    def test_partial_or_conflicting_observations_are_not_stopped(self):
        for data in [{}, {"runtime": {}}, {"runtime": {"vmPid": None}}, {"androidStarted": True},
                     {"identityEvidence": {"runtimeState": 2}}]:
            self.assertFalse(stopped(data if not data else {**instance(), **data}))
        self.assertTrue(stopped(instance()))

    def test_incomplete_start_record_is_not_a_confirmed_owner(self):
        self.pending["before"]["runtime"]["playerStartTicks"] = None
        self.assertEqual(self.outcome(instance()), "pending")
        self.assertEqual(self.outcome(instance(1), listener=True), "pending")
