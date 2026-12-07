// net.js: the only file in the UI that makes a request. Every other file calls one of these six helpers,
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

/** POST a form body; resolves true (2xx: the server answers 204, never a redirect), 'busy' (409: the server is already making
 *  it), { detail } (a 4xx/5xx whose JSON says why: the server's own words, for the page to escape and show), false (any
 *  other failure) or 'slow' (no answer within 120 s: the server may still finish). NEXT 458a: never follows a page. */
export const postForm = (url, body) => withTimeout(120000, async (signal) => { try { const r = await fetch(url, { method: 'POST', body, signal, redirect: 'manual' }); if (r.ok) return true; const j = await r.json().catch(() => null); const d = j && typeof j.detail === 'string' ? j.detail : null; if (r.status === 409 && d !== null && d.startsWith('a report is being made')) return 'busy'; return r.status >= 400 && d !== null ? { detail: d } : false; } catch (e) { return e && e.name === 'AbortError' ? 'slow' : false; } });

/** POST a form body once and hand back the answer itself: { status, json } (json null when the body is no JSON), 'slow'
 *  (no answer within `ms`: the server may still finish) or false (no answer at all). Never resent. The /ui Stop:
 *  its 202 and 409 bodies say which of their lines to show. */
export const postAnswer = (url, body, ms) => withTimeout(ms, async (signal) => { try { const r = await fetch(url, { method: 'POST', body, signal }); return { status: r.status, json: await r.json().catch(() => null) }; } catch (e) { return e && e.name === 'AbortError' ? 'slow' : false; } });

/** GET a page as HTML, once: { status, url, redirected, type, html } (redirects followed, as fetched), or false (no answer
 *  within 30 s, or none at all). T03: the Advanced form reads the classic form's page through this; its first load
 *  checks the scan tools, which can take that long. */
export const getPage = (url) => withTimeout(30000, async (signal) => { try { const r = await fetch(url, { headers: { Accept: 'text/html' }, signal }); return { status: r.status, url: r.url, redirected: r.redirected, type: r.headers.get('content-type') ?? '', html: await r.text() }; } catch { return false; } });

/** POST a form body once and hand back the page it answers with: { status, url, redirected, type, html } (redirects
 *  followed), 'slow' (no answer within 120 s: the server may still finish) or false (no answer at all). Never resent.
 *  T03: the Advanced form's start. */
export const postPage = (url, body) => withTimeout(120000, async (signal) => { try { const r = await fetch(url, { method: 'POST', body, headers: { Accept: 'text/html' }, signal }); return { status: r.status, url: r.url, redirected: r.redirected, type: r.headers.get('content-type') ?? '', html: await r.text() }; } catch (e) { return e && e.name === 'AbortError' ? 'slow' : false; } });
