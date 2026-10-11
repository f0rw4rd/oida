"""registry.PASSIVE / ACTIVE must stay in sync with _SCANNER_CONFIGS.

The two lists are written out by hand for readability; this keeps them
from drifting when a scanner is added, removed or recategorised.
"""

from oida.protocols.discovery import registry


def test_every_registry_entry_is_listed_once():
    listed = registry.PASSIVE + registry.ACTIVE
    assert len(listed) == len(set(listed)), "a scanner is listed twice"
    assert set(listed) == set(registry._SCANNER_CONFIGS)


def test_lists_match_each_entry_category():
    for name, config in registry._SCANNER_CONFIGS.items():
        category = config[3]
        expected = registry.PASSIVE if category == "passive" else registry.ACTIVE
        assert name in expected, f"{name} ({category}) is in the wrong list"
