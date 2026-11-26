// net.js: the only file in the UI that makes a request. Every other file calls one of these four helpers,
// and tests/test_static_ui.py checks each call's URL argument against an allow-list of templates.
// Each request gives up after a set time (an AbortController), so a stalled one never leaves the page waiting.
const withTimeout = async (ms, run) => {
  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), ms);
  try { return await run(ctl.signal); } finally { clearTimeout(timer); }
};

/** GET a JSON document; throws on a non-2xx answer. */
export const getJSON = (url) => withTimeout(12000, async (signal) => {
  const r = await fetch(url, { headers: { Accept: 'application/json' }, signal });
  if (!r.ok) throw new Error(String(r.status));
  return r.json();
});

/** Does this URL answer a HEAD request with a 2xx? (false on any failure) */
export const headOk = (url) => withTimeout(8000, async (signal) => { try { return (await fetch(url, { method: 'HEAD', signal })).ok; } catch { return false; } });

/** POST a form body; resolves true (2xx), 'busy' (409: the server is already making it), false (any failure) or 'slow' (no answer within 120 s: the server may still finish). */
export const postForm = (url, body) => withTimeout(120000, async (signal) => { try { const r = await fetch(url, { method: 'POST', body, signal }); if (r.ok) return true; if (r.status !== 409) return false; const j = await r.json().catch(() => null); return j && typeof j.detail === 'string' && j.detail.startsWith('a report is being made') ? 'busy' : false; } catch (e) { return e && e.name === 'AbortError' ? 'slow' : false; } });

/** POST a form body once and hand back the answer itself: { status, json } (json null when the body is no JSON), 'slow'
 *  (no answer within `ms`: the server may still finish) or false (no answer at all). Never resent. P2's run-page Stop:
 *  its 202 and 409 bodies say which of their lines to show. */
export const postAnswer = (url, body, ms) => withTimeout(ms, async (signal) => { try { const r = await fetch(url, { method: 'POST', body, signal }); return { status: r.status, json: await r.json().catch(() => null) }; } catch (e) { return e && e.name === 'AbortError' ? 'slow' : false; } });
