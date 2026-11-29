// pages/where.js (rehearsal Q8, 27 Nov): the "<site>, <range>" words a page's kicker says (Home, Fix first, Changes), one copy.
// scanengine/cli.py names a new site "Network <cidr>", so a kicker read "Network 203.0.113.0/24, 203.0.113.0/24.": a range is said
// once when every allow entry is a whole word of the site name (whole words, so /2 never matches /24). A scope the console could
// not read (feed.meta.scope_known not true, as scope.js: false from feed.js, or missing) says "range not read", never looks like no range at all. Plain text: the
// caller escapes it.
// B9 item 8 (pen 29 Nov): the approved ranges for a check (pages/inetcard.js publicInScope), from this one reader; null when the
// console could not read the scope (fail closed: never read as "no range")
export function scopeAllow(feed) {
  return feed.meta?.scope_known === true && Array.isArray(feed.meta.scope?.allow) ? feed.meta.scope.allow : null;
}

export function siteWhere(ctx, feed) {
  const s = (ctx.sites || []).find((x) => x.site === ctx.site);
  const allow = Array.isArray(feed.meta.scope?.allow) ? feed.meta.scope.allow : [];
  const name = String(s?.display_name || ctx.site || ''), words = name.split(/[\s,·]+/);
  if (feed.meta.scope_known !== true) return `${name}, range not read`;   // Q8 b: missing reads as not read (fail closed)
  const once = allow.length > 0 && allow.every((c) => words.includes(String(c)));
  return once || !allow.length ? name : `${name}, ${allow.join(' · ')}`;
}
