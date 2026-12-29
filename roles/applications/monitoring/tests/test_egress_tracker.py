"""Tests for egress-tracker.py's pure logic: python3 -m pytest roles/applications/monitoring/tests"""
import datetime as dt
import importlib.util
import pathlib

_spec = importlib.util.spec_from_file_location(
    "egress_tracker", pathlib.Path(__file__).parent.parent / "files" / "egress-tracker.py")
et = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(et)

UTC = dt.timezone.utc


def r(tx, rx=0, wtx=0, wrx=0):
    return {"ens5_tx": tx, "ens5_rx": rx, "wg0_tx": wtx, "wg0_rx": wrx}


def test_first_reading_only_sets_baseline():
    s = et.accumulate({}, r(1000), dt.datetime(2027, 1, 5, tzinfo=UTC))
    assert s["totals"]["ens5_tx"] == 0 and s["last"]["ens5_tx"] == 1000


def test_deltas_add_up():
    now = dt.datetime(2027, 1, 5, tzinfo=UTC)
    s = et.accumulate({}, r(1000, wtx=10), now)
    s = et.accumulate(s, r(1500, wtx=30), now)
    s = et.accumulate(s, r(1600, wtx=35), now)
    assert s["totals"]["ens5_tx"] == 600 and s["totals"]["wg0_tx"] == 25


def test_counter_reset_counts_new_value():
    now = dt.datetime(2027, 1, 5, tzinfo=UTC)
    s = et.accumulate({}, r(10_000), now)
    s = et.accumulate(s, r(12_000), now)
    s = et.accumulate(s, r(300), now)      # bastion rebooted
    assert s["totals"]["ens5_tx"] == 2_000 + 300


def test_month_rollover_starts_fresh():
    s = et.accumulate({}, r(1000), dt.datetime(2027, 1, 31, 23, 59, tzinfo=UTC))
    s = et.accumulate(s, r(5000), dt.datetime(2027, 1, 31, 23, 59, 30, tzinfo=UTC))
    assert s["totals"]["ens5_tx"] == 4000
    s = et.accumulate(s, r(5600), dt.datetime(2027, 2, 1, 0, 0, 30, tzinfo=UTC))
    assert s["month"] == "2027-02" and s["totals"]["ens5_tx"] == 600


def test_projection():
    now = dt.datetime(2027, 1, 11, tzinfo=UTC)     # 10 of 31 days gone
    assert round(et.projected(10 * 2**30, now) / 2**30, 1) == 31.0
    early = dt.datetime(2027, 1, 1, 6, tzinfo=UTC)
    assert et.projected(5, early) == 5


def test_parse_fetchif():
    text = ("Mon Dec 28 23:13:43 PST 2026\n"
            "  eth0: 4297527421 4410033    0    0    0     0          0         0 "
            "3011330882 2955935    0    0    0     0       0          0\n")
    assert et.parse_fetchif(text, "eth0") == (4297527421, 3011330882)
