import pytest

from detection import ewma, iqr, zscore
from detection.decision_engine import evaluate
from monitoring.traffic_monitor import client_identity
from tests.helpers import make_config

STEADY = [3, 4, 3, 5, 4, 3, 4, 4]


@pytest.mark.parametrize("detector", [zscore, ewma, iqr])
def test_each_method_flags_spike_only(detector):
    assert detector.detect(STEADY, 90)[0]
    assert not detector.detect(STEADY, 4)[0]


@pytest.mark.parametrize("detector", [zscore, ewma, iqr])
def test_flat_history_does_not_crash_or_flag_tiny_change(detector):
    assert not detector.detect([5] * 10, 6)[0]


def test_risk_levels(tmp_path):
    cfg = make_config(tmp_path)
    assert evaluate(STEADY, 4, cfg).level == "Normal"
    critical = evaluate(STEADY, 90, cfg)
    assert (critical.triggers, critical.level) == (3, "Critical")


def test_warm_up_never_triggers(tmp_path):
    cfg = make_config(tmp_path)
    assert evaluate([3, 3], 1000, cfg).warming_up
    idle = evaluate([0] * 20, 1000, cfg)
    assert idle.warming_up and idle.triggers == 0


def test_forwarded_header_ignored_from_untrusted_peer():
    assert client_identity("203.0.113.9", "1.2.3.4", []) == ("203.0.113.9", False)
    assert client_identity("203.0.113.9", None, []) == ("203.0.113.9", True)


def test_trusted_proxy_uses_rightmost_untrusted_address():
    proxies = ["10.0.0.0/24"]
    assert client_identity("10.0.0.1", "6.6.6.6, 198.51.100.7, 10.0.0.2", proxies) == ("198.51.100.7", True)
    assert client_identity("10.0.0.1", "garbage", proxies) == ("10.0.0.1", False)
    assert client_identity("10.0.0.1", None, proxies) == ("10.0.0.1", False)
