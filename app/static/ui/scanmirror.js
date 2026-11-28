// scanmirror.js: SAFETY (item 4, review NEXT on 50b05f76). Before a site's first scan the frame writes the empty view
// (empty.js) straight into #main; its "Scan this network" only clicks the top button (#scan-btn, frame.js [data-scan-now]),
// so it copies that button's off state and words: never a ready-looking button while the top one is off ("Checking…" before
// the slot is read, "Scan running", "Stopping…"). No top button: off (fail closed). It can only turn a button off, never on.
// Only the label's text node is set, so the search icon stays.
export function mirrorScan(root) {
  const top = document.getElementById('scan-btn');
  const mirror = () => root.querySelectorAll('[data-scan-now]').forEach((b) => {
    b.disabled = !top || top.disabled;
    const say = (top && top.textContent.trim()) || 'Scan this network';
    const label = [...b.childNodes].reverse().find((n) => n.nodeType === Node.TEXT_NODE && n.nodeValue.trim());
    if (!label) b.append(say);
    else if (label.nodeValue !== say) label.nodeValue = say;
  });
  // it watches #scan-btn itself: nothing removes that node, and a removed top would be seen only at the next render (off then)
  mirror();
  const watch = top ? new MutationObserver(mirror) : null;
  watch?.observe(top, { attributes: true, attributeFilter: ['disabled'], childList: true, characterData: true, subtree: true });
  return { destroy() { watch?.disconnect(); } };
}
