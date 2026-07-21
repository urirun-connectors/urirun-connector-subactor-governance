from urirun_connector_subactor_governance import core


def test_process_pack_routes_are_exact():
    routes = core.bindings()["bindings"]
    assert "simulation://remediation/command/run" in routes
    assert "audit://remediation/command/append" in routes
    assert "simulation://host/remediation/command/run" not in routes


def test_simulation_accepts_only_zero_effects():
    accepted = core.simulate_remediation("project-1")
    denied = core.simulate_remediation("project-1", infrastructure_mutations=1)
    assert accepted["ok"]
    assert accepted["mode"] == "read_only"
    assert accepted["executable"] is False
    assert denied["ok"] is False


def test_audit_receipt_is_deterministic_and_bounded():
    first = core.append_remediation_audit("project-1", "PLF-623")
    second = core.append_remediation_audit("project-1", "PLF-623")
    assert first["ok"]
    assert first["receipt_sha256"] == second["receipt_sha256"]
    assert first["durable_envelope"] == "urirun_execution_record"


def test_invalid_identifiers_fail_closed():
    assert core.simulate_remediation("../secret")["ok"] is False
    assert core.append_remediation_audit("project-1", "bad value")["ok"] is False
