"""NEXT 200: the autouse outside-fetch stub hands every test the same file; a parallel reader must never see it half-written."""
import threading

from scanengine import outside_fetch


def test_the_stub_list_is_never_seen_half_written(tmp_path):
    first = outside_fetch.exclusion_file(tmp_path)
    head = first.read_text()[:20]
    assert head
    stop, bad = threading.Event(), []

    def reader():
        while not stop.is_set():
            text = first.read_text()
            if not text.startswith(head):
                bad.append(text[:40])

    readers = [threading.Thread(target=reader) for _ in range(3)]
    for t in readers:
        t.start()
    try:
        for _ in range(120):
            outside_fetch.exclusion_file(tmp_path)
    finally:
        stop.set()
        for t in readers:
            t.join()
    assert bad == [], f"a reader saw a partial list: {bad[:3]}"
