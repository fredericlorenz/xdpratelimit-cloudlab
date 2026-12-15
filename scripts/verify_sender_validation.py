#!/usr/bin/env python3
"""Reject incomplete sender-validation experiment evidence."""

import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "victim/ratelimit"))
from stats import counters, decode  # noqa: E402
from verify_attack import packet_counts  # noqa: E402
from verify_attack_sender_validation import AUTH_CONFIG_FIELDS, admission_evidence  # noqa: E402


def fail_if(condition, message, failures):
    if condition:
        failures.append(message)


def percentile(values, percentile_value):
    ordered = sorted(values)
    index = round((len(ordered) - 1) * percentile_value)
    return ordered[index]


def validation_configuration(maps):
    entries = maps["rl_auth_cfg"]["entries"]
    if len(entries) != 1:
        raise ValueError("expected one sender-validation configuration entry")
    value = entries[0]["value"]
    if isinstance(value, dict):
        return {field: int(value[field]) for field in AUTH_CONFIG_FIELDS}
    return decode(value, AUTH_CONFIG_FIELDS, "=QQIHH")


def verify(scenario, transcript, evidence):
    failures = []
    mode = scenario["mode"]
    if mode == "hot-path":
        return verify_hot_path(scenario, transcript, failures)

    fail_if(transcript.get("schema_version") != 1, "unsupported transcript schema", failures)
    fail_if(transcript.get("mode") != mode, "scenario and transcript modes differ", failures)
    fail_if(
        transcript.get("trial_id") != scenario["trial_id"],
        "scenario and transcript trial IDs differ",
        failures,
    )

    maps = evidence.get("maps", {})
    try:
        auth = admission_evidence(maps)
        auth_config = validation_configuration(maps)
        regular_packets = sum(packet_counts(maps["rl_stats"]["entries"]).values())
        state_insertions = sum(
            counters(cpu["value"])["map_inserts"]
            for entry in maps["rl_stats"]["entries"]
            for cpu in entry["values"]
        )
    except (KeyError, TypeError, ValueError, IndexError) as error:
        return {"valid": False, "outcome": "invalid", "failures": [str(error)]}
    fail_if(auth is None, "sender validation was not enabled", failures)
    if auth is None:
        auth = {}

    expected_interval = 1_000_000_000 // scenario["validation_pps"]
    fail_if(
        auth_config["interval_ns"] != expected_interval,
        "XDP validation rate differs from the scenario",
        failures,
    )
    fail_if(
        auth_config["tolerance_ns"] != (scenario["validation_burst"] - 1) * expected_interval,
        "XDP validation burst differs from the scenario",
        failures,
    )

    metrics = {
        "auth_counters": auth,
        "regular_packets": regular_packets,
        "state_map_insertions": state_insertions,
    }

    if mode == "admission":
        verify_admission(scenario, transcript, auth, regular_packets, state_insertions, failures)
    elif mode == "replay":
        verify_replay(transcript, auth, regular_packets, state_insertions, failures)
    elif mode == "budget":
        metrics.update(
            verify_budget(
                scenario,
                transcript,
                auth,
                expected_interval,
                regular_packets,
                state_insertions,
                failures,
            )
        )
    elif mode == "handshake":
        metrics.update(
            verify_handshake(
                scenario, transcript, auth, regular_packets, state_insertions, failures
            )
        )
    else:
        failures.append(f"unsupported verifier mode: {mode}")

    return {
        "valid": not failures,
        "outcome": "passed" if not failures else "invalid",
        "mode": mode,
        "failures": failures,
        "metrics": metrics,
    }


def verify_admission(scenario, transcript, auth, regular_packets, state_insertions, failures):
    admissions = transcript.get("reply_capable_admissions", [])
    replays = transcript.get("cookie_replays", [])
    expected_sources = scenario.get("sources", [])

    fail_if(
        [record.get("source") for record in admissions] != expected_sources,
        "reply-capable sources are incomplete or out of order",
        failures,
    )
    fail_if(
        any(
            not record.get("challenge_received")
            or not record.get("ack_received")
            or not record.get("application_reply_received")
            for record in admissions
        ),
        "a reply-capable source did not complete admission",
        failures,
    )
    fail_if(replays, "admission evidence must not contain replayed cookies", failures)

    fail_if(
        auth.get("control_passed") != 2 * len(admissions),
        "XDP did not pass exactly one request and response per source",
        failures,
    )
    fail_if(
        auth.get("control_dropped") != 0,
        "low-rate validation unexpectedly exhausted its budget",
        failures,
    )

    fail_if(
        auth.get("permission_consumed") != len(admissions),
        "not every admitted source consumed one permit",
        failures,
    )
    fail_if(
        auth.get("new_key_rejected") != 0,
        "a legitimate application probe was rejected",
        failures,
    )

    fail_if(
        regular_packets != len(admissions),
        "expected one application probe per admitted source",
        failures,
    )
    fail_if(
        state_insertions != len(admissions),
        "expected one state insertion per admitted source",
        failures,
    )


def verify_replay(transcript, auth, regular_packets, state_insertions, failures):
    admissions = transcript.get("reply_capable_admissions", [])
    replays = transcript.get("cookie_replays", [])
    cases = {record.get("case"): record for record in replays}
    expected = {
        "same-address-before-expiry": True,
        "different-address": False,
        "same-address-after-expiry": False,
    }

    fail_if(
        len(admissions) != 2
        or any(not record.get("application_reply_received") for record in admissions),
        "both lab-owned sources must be independently admitted",
        failures,
    )

    fail_if(set(cases) != set(expected), "replay evidence is incomplete", failures)
    fail_if(
        any(
            cases.get(case, {}).get("ack_received") != accepted
            for case, accepted in expected.items()
        ),
        "observed replay result differs from expectation",
        failures,
    )

    fail_if(
        auth.get("control_passed") != 7,
        "unexpected number of validation packets passed XDP",
        failures,
    )
    fail_if(
        auth.get("control_dropped") != 0,
        "replay trial exhausted the admission budget",
        failures,
    )

    fail_if(
        auth.get("permission_consumed") != 2 or regular_packets != 2 or state_insertions != 2,
        "independent source admissions are incomplete",
        failures,
    )
    fail_if(
        auth.get("new_key_rejected") != 0,
        "an independently admitted source was rejected",
        failures,
    )


def verify_budget(
    scenario, transcript, auth, expected_interval, regular_packets, state_insertions, failures
):
    sent = transcript.get("packets_sent")
    duration = transcript.get("send_duration_ns")
    fail_if(sent != scenario.get("packets"), "budget transmission was incomplete", failures)
    fail_if(
        auth.get("control_passed", 0) + auth.get("control_dropped", 0) != sent,
        "XDP budget counters do not account for all packets",
        failures,
    )

    expect_drops = scenario["expect_budget_drops"]
    if expect_drops:
        expected_passed = min(sent, scenario["validation_burst"])
        fail_if(
            type(duration) is not int or duration <= 0 or duration >= expected_interval,
            "bounded burst did not complete within one budget interval",
            failures,
        )
        fail_if(
            auth.get("control_passed") != expected_passed
            or auth.get("control_dropped") != sent - expected_passed,
            "bounded burst counters differ from the configured budget",
            failures,
        )
    else:
        fail_if(
            auth.get("control_passed") != sent or auth.get("control_dropped") != 0,
            "paced control unexpectedly exceeded the budget",
            failures,
        )

    fail_if(
        auth.get("permission_consumed") != 0 or state_insertions != 0,
        "synthetic budget traffic allocated rate-limit state",
        failures,
    )
    fail_if(
        auth.get("new_key_rejected") != regular_packets
        or regular_packets > auth.get("control_passed", 0),
        "unexpected regular traffic during budget test",
        failures,
    )
    return {"send_duration_ns": duration}


def verify_handshake(scenario, transcript, auth, regular_packets, state_insertions, failures):
    samples = transcript.get("samples", [])
    fail_if(
        len(samples) != scenario.get("samples"),
        "handshake sample count is incomplete",
        failures,
    )
    fail_if(
        any(
            not sample.get("ack_received") or not sample.get("application_reply_received")
            for sample in samples
        ),
        "a handshake or paired application probe failed",
        failures,
    )

    fail_if(
        auth.get("control_passed") != 2 * len(samples),
        "XDP control counters differ from handshake samples",
        failures,
    )
    fail_if(
        auth.get("control_dropped") != 0,
        "handshake measurement exceeded the validation budget",
        failures,
    )

    fail_if(
        auth.get("permission_consumed") != 1
        or auth.get("new_key_rejected") != 0
        or regular_packets != len(samples)
        or state_insertions != 1,
        "established-source evidence is incomplete",
        failures,
    )

    metrics = {}
    if samples:
        totals = [sample["total_ns"] for sample in samples]
        metrics["first_admission_protocol_exchange_ns"] = totals[0]
        if len(totals) > 1:
            repeats = totals[1:]
            metrics["established_source_protocol_exchange_ns"] = {
                "count": len(repeats),
                "median": statistics.median(repeats),
                "p95": percentile(repeats, 0.95),
                "minimum": min(repeats),
                "maximum": max(repeats),
            }
        metrics["application_latency_ns"] = {
            "median": statistics.median(sample["application_rtt_ns"] for sample in samples),
        }
    return metrics


def verify_hot_path(scenario, transcript, failures=None):
    failures = [] if failures is None else failures
    off = transcript.get("off_ns", [])
    on = transcript.get("on_ns", [])
    rounds = scenario.get("rounds")

    fail_if(
        transcript.get("method") != "BPF_PROG_TEST_RUN", "unexpected benchmark method", failures
    )
    fail_if(
        transcript.get("path") != "existing-source",
        "benchmark did not use an established source",
        failures,
    )
    fail_if(
        transcript.get("repeat") != scenario.get("repeat"),
        "benchmark repeat count differs from configuration",
        failures,
    )

    fail_if(
        transcript.get("rounds") != rounds or len(off) != rounds or len(on) != rounds,
        "paired benchmark samples are incomplete",
        failures,
    )
    fail_if(
        any(type(value) is not int or value <= 0 for value in [*off, *on]),
        "benchmark contains invalid durations",
        failures,
    )

    metrics = {}
    if not failures:
        differences = [enabled - disabled for disabled, enabled in zip(off, on)]
        metrics = {
            "paired_kernel_duration_difference_ns": differences,
            "median_kernel_duration_difference_ns": statistics.median(differences),
            "median_off_kernel_duration_ns": statistics.median(off),
            "median_on_kernel_duration_ns": statistics.median(on),
        }
    return {
        "valid": not failures,
        "outcome": "passed" if not failures else "invalid",
        "mode": "hot-path",
        "failures": failures,
        "metrics": metrics,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", required=True, type=Path)
    parser.add_argument("--transcript", required=True, type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    try:
        scenario = json.loads(args.scenario.read_text(encoding="utf-8"))
        transcript = json.loads(args.transcript.read_text(encoding="utf-8"))
        if scenario.get("mode") != "hot-path" and args.evidence is None:
            raise ValueError("network scenarios require frozen XDP evidence")
        evidence = json.loads(args.evidence.read_text(encoding="utf-8")) if args.evidence else {}
        report = verify(scenario, transcript, evidence)
    except (OSError, ValueError, TypeError, KeyError) as error:
        report = {"valid": False, "outcome": "invalid", "failures": [str(error)]}

    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
