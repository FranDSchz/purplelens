"""Unit tests for official FIRST CVSS v3.1 Base Score engine."""

import pytest

from purplelens.cvss import calculate_cvss31, parse_vector


def test_critical_root_shell_vector():
    res = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert res.base_score == 9.8
    assert res.severity == "Critical"
    assert res.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_ftp_anonymous_readonly_vector():
    res = parse_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
    assert res.base_score == 5.3
    assert res.severity == "Medium"


def test_scope_changed_ftp_write_whatif():
    # Official FIRST v3.1 score for AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:N is 9.3 (Critical)
    res = calculate_cvss31(av="N", ac="L", pr="N", ui="N", s="C", c="L", i="H", a="N")
    assert res.base_score == 9.3
    assert res.severity == "Critical"


def test_scope_changed_low_privileges_xss():
    # Official FIRST v3.1 example: AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N -> 5.4 Medium
    res = parse_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N")
    assert res.base_score == 5.4
    assert res.severity == "Medium"


def test_zero_impact_scores_zero():
    res = calculate_cvss31(av="N", ac="L", pr="N", ui="N", s="U", c="N", i="N", a="N")
    assert res.base_score == 0.0
    assert res.severity == "None"


def test_invalid_metric_raises():
    with pytest.raises(ValueError):
        calculate_cvss31(av="Z", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H")
