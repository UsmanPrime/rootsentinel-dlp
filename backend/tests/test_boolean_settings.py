"""A switch is true or false. Any other spelling stops the start, so nobody believes that a control is on while it is off."""
import json

import pytest

from app import enterprise_runtime
from app.settings import Settings

SWITCHES = {"ROOTSENTINEL_SECURE_COOKIES": "secure_cookies", "ROOTSENTINEL_VISITOR_MODE_ENABLED": "visitor_mode_enabled",
            "ROOTSENTINEL_ENTERPRISE_DETECTION_ENABLED": "enterprise_detection_enabled",
            "ROOTSENTINEL_INDEPENDENT_RELEASE_REQUIRED": "independent_release_required"}
WRONG = ("", "1", "0", "yes", "no", "on", "off", "ture", " true", "true ", "none")
FLAGS = ("local_qualification", "isolated_restore", "approved_outbound_smtp", "azure_publication_enabled",
         "structured_inspection_enabled", "managed_connectors", "qualified_native_cdc",
         "tenant_release.mac_required", "retained_objects.qualified_private_versioned_container")


@pytest.fixture
def environment(monkeypatch, system):
    settings = system[0]
    for name in SWITCHES:
        monkeypatch.delenv(name, raising=False)
    for name, value in (("RUNTIME_ROOT", settings.paths.runtime), ("ARTIFACT_ROOT", settings.paths.artifacts),
                        ("DATABASE_URL", settings.database_url), ("ORIGIN", settings.origin), ("MODE", "local")):
        monkeypatch.setenv("ROOTSENTINEL_" + name, str(value))
    return monkeypatch


@pytest.mark.parametrize("name", SWITCHES)
def test_environment_switches_accept_true_and_false_in_any_case_and_nothing_else(environment, name):
    for value, expected in (("true", True), ("TRUE", True), ("True", True), ("false", False), ("FALSE", False), ("False", False)):
        environment.setenv(name, value)
        assert getattr(Settings.from_environment(), SWITCHES[name]) is expected, value
    for value in WRONG:
        environment.setenv(name, value)
        with pytest.raises(ValueError, match=name):
            Settings.from_environment()


def test_an_absent_switch_keeps_its_safe_default(environment):
    settings = Settings.from_environment()
    assert [getattr(settings, field) for field in SWITCHES.values()] == [True, False, False, False]


def with_flag(flag, value, **config):
    section, _, name = flag.rpartition(".")
    return config | ({section: {name: value}} if section else {name: value})


@pytest.mark.parametrize("flag", FLAGS)
def test_configuration_switches_accept_true_and_false_in_any_case_and_nothing_else(flag):
    section, _, name = flag.rpartition(".")
    for value, expected in ((True, True), (False, False), ("true", True), ("TRUE", True), ("False", False)):
        read = enterprise_runtime._switches(with_flag(flag, value))
        assert (read[section] if section else read)[name] is expected
    for value in (*WRONG, 1, 0, None, [], {}):
        with pytest.raises(ValueError, match=name):
            enterprise_runtime._switches(with_flag(flag, value))


@pytest.mark.parametrize("flag", (*FLAGS, "production_activation"))
def test_a_production_configuration_needs_real_boolean_values(flag, monkeypatch):
    monkeypatch.setattr(enterprise_runtime, "_private", lambda *args: json.dumps({}).encode())
    for value in ("true", "false" if flag != "production_activation" else "True", 1):
        config = {"production_activation": True} | with_flag(flag, value)
        with pytest.raises(ValueError, match=flag.rpartition(".")[2]):
            enterprise_runtime._require_activation("tenant-api", config)


def test_a_wrong_switch_stops_every_mode_before_anything_starts(monkeypatch):
    monkeypatch.setattr(enterprise_runtime, "_services", lambda config: pytest.fail("the service was started"))
    for mode in ("tenant-api", "worker-once", "witness-status", "migrate"):
        with pytest.raises(ValueError, match="managed_connectors"):
            enterprise_runtime.run(mode, {"local_qualification": True, "managed_connectors": "yes"})


def test_the_switch_is_read_as_a_boolean_after_the_start(monkeypatch):
    seen = {}

    def services(config):
        seen.update(config)
        raise RuntimeError("stop here")

    monkeypatch.setattr(enterprise_runtime, "_services", services)
    with pytest.raises(RuntimeError):
        enterprise_runtime.run("tenant-api", {"local_qualification": "TRUE", "managed_connectors": "True"})
    assert seen["managed_connectors"] is True and seen["local_qualification"] is True
