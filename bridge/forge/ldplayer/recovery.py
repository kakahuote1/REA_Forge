"""Interpret existing observations only; never start a device or retry a command."""

from __future__ import annotations

import re

_EMPTY_RUNTIME = dict.fromkeys(("playerPid", "playerStartTicks", "vmPid", "vmStartTicks"))


def stopped(observed):
    """Require positive stopped state and an explicit absence of both processes."""
    state = observed.get("identityEvidence", {}).get("runtimeState")
    return (type(state) is int and state == 0 and observed.get("androidStarted") is False
            and observed.get("runtime") == _EMPTY_RUNTIME)


def _process(runtime, label):
    pid, ticks = runtime.get(label + "Pid"), runtime.get(label + "StartTicks")
    if type(pid) is int and pid > 0 and isinstance(ticks, str) and re.fullmatch(r"[1-9][0-9]{0,19}", ticks):
        return pid, ticks
    return None


def preparation_outcome(pending, observed, configured, listener):
    """A machine-wide listener cannot attest to an earlier player incarnation."""
    before, parameters = pending["before"], pending["parameters"]
    index, generation = parameters["index"], parameters["expected_generation"]
    if (pending.get("operation") != "forge_prepare_ldplayer_environment"
            or pending.get("state") != "pending" or type(index) is not int or index <= 0
            or pending.get("index") != index or configured is not True
            or not isinstance(generation, str) or not re.fullmatch(r"[0-9a-f]{64}", generation)
            or before.get("machineUuid") != observed.get("machineUuid")
            or any(row.get("index") != index or row.get("physicalGeneration") != generation
                   for row in (before, observed))):
        return "pending"
    if stopped(before):
        return "configuration_only" if stopped(observed) else "pending"
    start = before["runtime"]
    player = _process(start, "player")
    if (not player or set(start) != set(_EMPTY_RUNTIME) or not before.get("machineUuid")
            or before["identityEvidence"].get("runtimeState") not in (0, 1, 2)):
        return "pending"
    previous_vm = _process(start, "vm")
    if not previous_vm and (start["vmPid"] is not None or start["vmStartTicks"] is not None):
        return "pending"
    if stopped(observed):
        return "interrupted"
    current = observed["runtime"]
    vm = _process(current, "vm")
    if (listener is True and observed["identityEvidence"].get("runtimeState") == 1
            and observed.get("androidStarted") is True and _process(current, "player") == player
            and vm and (previous_vm is None or previous_vm == vm)):
        return "observed"
    return "pending"
