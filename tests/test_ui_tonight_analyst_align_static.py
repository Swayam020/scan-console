"""Analyst portal alignment pass (Swayam 29 Nov 16:51, after his real-scan test: centring, cut-off graphics, wrapping tables, as
on the client tabs). Checked on a read-only copy of the real run at 1920/1440/1366: on a 1920 screen the across layout's narrow
stage cards cut their counts and calls off with '…'; in the selected stage's Counts card the names broke mid-word."""
from pathlib import Path

P = Path(__file__).resolve().parents[1] / "app/static_analyst/pipeline"
JS = (P / "main.js").read_text()
CSS = (P / "style.css").read_text()


def test_narrow_across_cards_wrap_their_words_instead_of_cutting_them():
    assert "const short = !vertical && nodeW < 168;" in JS
    assert "const NH = (ratesOn ? 126 : 106) + (short ? 45 : vertical ? 15 : 0);" in JS   # two more lines on a narrow across card; down layout as before
    assert "root.classList.toggle('ap-short', short);" in JS
    assert ".a-pipeline.ap-short .ap-n-sum, .a-pipeline.ap-short .ap-n-act { white-space: normal; text-overflow: clip;" in CSS
    assert "-webkit-line-clamp: 2; line-height: 1.3; }" in CSS and ".a-pipeline.ap-short .ap-n-why { -webkit-line-clamp: 3; }" in CSS


def test_counts_names_wrap_whole_and_the_side_cards_are_wide_enough():
    assert ".a-pipeline .ap-d-side { grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); }" in CSS
    assert ".a-pipeline .ap-kv dt { color: var(--steel); overflow-wrap: break-word; word-break: normal; }" in CSS
    assert "minmax(160px, 1fr)" not in CSS
