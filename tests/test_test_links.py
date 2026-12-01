"""Tests for Shareable Threat Test Links (v2.8.0).

Pins the ?preset=&threshold= contract between the copy control, the one-shot
prefill applier (never auto-scans), the allowlists/caps, the delegated click
wiring, the real control IDs, plus the 2.8.0 release version pins.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HTML = (REPO / "public" / "index.html").read_text()
JS = (REPO / "public" / "firewall_engine.js").read_text()


def test_share_button_present_and_delegated():
    assert 'id="btnCopyTestLink"' in HTML
    assert 'aria-label="Copy shareable threat test link"' in HTML
    assert "getElementById('btnCopyTestLink')" in JS


def test_oneshot_prefill_applier():
    assert "function applyTestFromURL()" in JS
    assert "function copyTestLink(" in JS
    assert "__testLinkConsumed" in JS
    assert "applyTestFromURL();" in JS


def test_prefill_never_autoscans():
    # The boot invariant: prefill only; runScan fires on click only.
    idx = JS.index("function applyTestFromURL()")
    end = JS.index("function copyTestLink(")
    assert "runScan" not in JS[idx:end]


def test_values_validated_and_capped():
    assert "TEST_PRESETS.includes(p)" in JS
    assert "TEST_PRESETS.includes(presetSelect.value)" in JS
    assert "slider.min" in JS and "slider.max" in JS
    assert "Math.round(clamped / 0.05)" in JS


def test_serialized_ids_exist_in_html():
    for cid in ("promptInput", "presetSelect", "thresholdSlider",
                "thresholdDisplay", "btnCopyTestLink", "btnScanPrompt"):
        assert f'id="{cid}"' in HTML, f"missing control {cid}"


def test_no_new_innerhtml_sinks():
    # The 7 pre-existing app-shell sinks are untouched by the link feature.
    assert JS.count("innerHTML") == 7
    assert HTML.count("innerHTML") == 0


def test_version_pinned():
    assert "Agent Prompt Firewall v2.8.0" in HTML
    assert "2.7.0" not in HTML
    assert '"version": "2.8.0"' in (REPO / "package.json").read_text()
