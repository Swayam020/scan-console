"""NEXT 346 r1 (safety review of fc2672d8, Minor 1): the Services page's "AI and MCP services" card names the web
check's findings by title — app/static/ui/pages/services.js, AI_WORDS filters feed.state.findings on f.title. The
identity checks NEXT 346/416 added record findings whose titles are the templates' own info.name: "vLLM
OpenAI-Compatible API - Unauthenticated Exposure", "HuggingFace TEI & TGI - Detect", "llama.cpp - Detect". The
pattern must name those (and the services it already named, ollama), and must not name a plain web-server finding.

There is no JS test harness for services.js patterns, so (pen brief NEXT 346 r1) this test reads the pattern text out
of services.js and runs it over those titles — the same regex syntax (\\b, \\., alternation; /i = re.IGNORECASE).
The titles are the installed templates' info.name; no office data."""
import re
from pathlib import Path

SERVICES = Path(__file__).resolve().parents[1] / "app/static/ui/pages/services.js"

# the installed templates' info.name: the three NEXT 346 checks plus the card's original service
MATCHING = (
    "vLLM OpenAI-Compatible API - Unauthenticated Exposure",   # vllm-openai-api-exposed
    "HuggingFace TEI & TGI - Detect",                          # huggingface-tei-tgi-detect
    "llama.cpp - Detect",                                      # llamacpp-detect
    "Ollama - Improper Authorization",                         # the card's first service (AI3)
)
NOT_MATCHING = (
    "Apache httpd - Detect",        # a plain web-server finding names no AI service
)
# every word the pattern must hold: the card's original seven plus NEXT 346 r1's eight
WORDS = ("mcp", "ollama", "gradio", "langflow", "comfyui", "qdrant", "litellm",
         "vllm", r"llama\.cpp", "tgi", "tei", "huggingface", "openai", "anythingllm", "fooocus")


def _pattern_text():
    m = re.search(r"const AI_WORDS = /(.*)/i;", SERVICES.read_text(encoding="utf-8"))
    assert m, "services.js holds no AI_WORDS regex"
    return m.group(1)


def test_the_pattern_names_every_service_the_card_covers():
    """The pattern text itself: a word dropped here makes the card say "None found" on a finding it should name."""
    text = _pattern_text()
    for w in WORDS:
        assert w in text, w


def test_the_card_names_the_new_ai_findings():
    pattern = re.compile(_pattern_text(), re.IGNORECASE)
    for title in MATCHING:
        assert pattern.search(title), title


def test_a_plain_web_server_finding_is_not_named():
    pattern = re.compile(_pattern_text(), re.IGNORECASE)
    for title in NOT_MATCHING:
        assert not pattern.search(title), title