from __future__ import annotations

import pytest
from hermes_plugins.shodan import slash


@pytest.mark.parametrize("platform", ["", "telegram", "discord"])
def test_usage_keeps_markdown_for_surfaces_that_render_it(platform):
    text = slash.handle_slash("", platform=platform)
    assert text.startswith("**/shodan**")
    assert "```" in text


@pytest.mark.parametrize("platform", ["local", "cli", "desktop"])
def test_verbatim_surfaces_get_plain_text(platform):
    text = slash.handle_slash("", platform=platform)
    assert text.startswith("/shodan: internet exposure lookup")
    assert "**" not in text
    assert "```" not in text
    assert "lookup\n\n/shodan 1.1.1.1" in text
    assert "ledger\n\nSearches" in text


def test_plain_strips_bold_code_and_italic_lines():
    raw = "**1.1.1.1** · AS13335\n**3 matches** for `apache`\n\n_Answered from InternetDB._"
    assert (
        slash._plain(raw) == "1.1.1.1 · AS13335\n3 matches for apache\n\nAnswered from InternetDB."
    )


def test_plain_leaves_snake_case_alone():
    raw = "  query_credits_remaining: 50\nshodan_host and __init__.py"
    assert slash._plain(raw) == raw


def test_plain_strips_inline_italics():
    assert slash._plain("  1.1.1.1  _keyless result_") == "  1.1.1.1  keyless result"


def test_plain_strips_italics_that_contain_underscores():
    raw = "\n_Answered from InternetDB. Configure SHODAN_API_KEY for banners._"
    assert slash._plain(raw) == "Answered from InternetDB. Configure SHODAN_API_KEY for banners."
