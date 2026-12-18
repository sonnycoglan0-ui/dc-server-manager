// Discord Server Dashboard — local, zero-dependency Node server.
// Proxies the Discord API with a BOT token (Discord's API does not allow browser CORS,
// and user-account tokens / self-bots violate Discord's Terms of Service).
// Run:  node server.js   then open http://localhost:5173

const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = Number(process.env.PORT) || 5173;
const HOST = '127.0.0.1';
const API = 'https://discord.com/api/v10';
let TOKEN = process.env.DISCORD_BOT_TOKEN || null;
let BOT = null;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- Discord REST helper (auto-retries short rate limits) -------------------
async function dc(method, route, body, tries = 0) {
  if (!TOKEN) throw Object.assign(new Error('Not connected: add a bot token first.'), { status: 401 });
  const res = await fetch(API + route, {
    method,
    headers: {
      Authorization: 'Bot ' + TOKEN,
      'Content-Type': 'application/json',
      'User-Agent': 'DiscordBot (local-server-dashboard, 1.0)',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 429) {
    const j = await res.json().catch(() => ({ retry_after: 1 }));
    const wait = Number(j.retry_after || 1);
    // Short waits: retry here. Long waits (emoji uploads often hit these): let the client count down.
    if (wait <= 15 && tries < 5) { await sleep(wait * 1000 + 250); return dc(method, route, body, tries + 1); }
    throw Object.assign(new Error(`Rate limited by Discord for ${Math.ceil(wait)}s`), { status: 429, retry_after: wait });
  }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    let msg = (data && data.message) || res.statusText;
    if (data && data.errors) msg += ' — ' + JSON.stringify(data.errors).slice(0, 300);
    throw Object.assign(new Error(msg), { status: res.status, code: data && data.code });
  }
  return data;
}

// ---- Permissions ------------------------------------------------------------
const P = {
  CREATE_INSTANT_INVITE: 1n << 0n, KICK_MEMBERS: 1n << 1n, BAN_MEMBERS: 1n << 2n, ADMINISTRATOR: 1n << 3n,
  MANAGE_CHANNELS: 1n << 4n, MANAGE_GUILD: 1n << 5n, VIEW_CHANNEL: 1n << 10n, MENTION_EVERYONE: 1n << 17n,
  MANAGE_ROLES: 1n << 28n, MANAGE_WEBHOOKS: 1n << 29n, MANAGE_EXPRESSIONS: 1n << 30n,
  MODERATE_MEMBERS: 1n << 40n, CREATE_EXPRESSIONS: 1n << 43n,
};
const DANGEROUS = ['ADMINISTRATOR', 'MANAGE_GUILD', 'MANAGE_ROLES', 'MANAGE_CHANNELS', 'MANAGE_WEBHOOKS',
  'BAN_MEMBERS', 'KICK_MEMBERS', 'MENTION_EVERYONE', 'MODERATE_MEMBERS', 'MANAGE_EXPRESSIONS'];
const has = (perms, name) => (perms & P[name]) === P[name];

function memberPerms(guild, roles, member) {
  if (guild.owner_id === member.user?.id) return -1n;
  const byId = new Map(roles.map((r) => [r.id, r]));
  let perms = BigInt(byId.get(guild.id)?.permissions || 0);
  for (const id of member.roles || []) perms |= BigInt(byId.get(id)?.permissions || 0);
  return perms;
}

// ---- Health rating ----------------------------------------------------------
const EMOJI_LIMIT = [50, 100, 150, 250];
const STICKER_LIMIT = [5, 15, 30, 60];

function healthReport(g, channels, roles, emojis, stickers) {
  const findings = [];
  const add = (sev, area, text) => findings.push({ sev, area, text });
  const cat = {};

  // Security — 40
  let s = 0;
  const vl = g.verification_level;
  s += [0, 4, 7, 9, 10][vl] ?? 0;
  if (vl < 2) add('high', 'Security', `Verification level is ${['None', 'Low', 'Medium', 'High', 'Highest'][vl]}. Raise to Medium or higher to slow raids and spam accounts.`);
  const ecf = g.explicit_content_filter;
  s += [0, 4, 8][ecf] ?? 0;
  if (ecf < 2) add(ecf === 0 ? 'high' : 'med', 'Security', 'Explicit media filter does not scan all members. Set it to "Filter messages from all members".');
  if (g.mfa_level === 1) s += 6; else add('med', 'Security', '2FA is not required for moderation actions. Enable "Require 2FA for moderation".');
  const everyone = roles.find((r) => r.id === g.id);
  const evPerms = BigInt(everyone?.permissions || 0);
  const evBad = DANGEROUS.filter((n) => has(evPerms, n));
  if (evBad.includes('ADMINISTRATOR')) add('high', 'Security', '@everyone has ADMINISTRATOR. Any member can do anything — remove it immediately.');
  else if (evBad.length) add('high', 'Security', `@everyone has dangerous permissions: ${evBad.join(', ')}.`);
  s += evBad.includes('ADMINISTRATOR') ? 0 : Math.max(0, 10 - evBad.length * 3);
  const adminRoles = roles.filter((r) => r.id !== g.id && has(BigInt(r.permissions), 'ADMINISTRATOR'));
  const humanAdminRoles = adminRoles.filter((r) => !r.managed);
  s += humanAdminRoles.length <= 2 ? 6 : humanAdminRoles.length <= 4 ? 3 : 0;
  if (humanAdminRoles.length > 2) add('med', 'Security', `${humanAdminRoles.length} roles grant Administrator (${humanAdminRoles.map((r) => r.name).join(', ')}). Keep this to 1–2.`);
  const adminBots = adminRoles.filter((r) => r.managed);
  if (adminBots.length) add('low', 'Security', `${adminBots.length} bot role(s) have Administrator: ${adminBots.map((r) => r.name).join(', ')}. Give bots only what they need.`);
  cat.security = { score: s, max: 40 };

  // Activity — 20
  const members = g.approximate_member_count || 0;
  const online = g.approximate_presence_count || 0;
  const ratio = members ? online / members : 0;
  const a = Math.round(Math.min(1, ratio / 0.25) * 20);
  if (ratio < 0.1 && members > 20) add('med', 'Activity', `Only ${(ratio * 100).toFixed(1)}% of members are online. Consider events, pings for news, or pruning inactive members.`);
  cat.activity = { score: a, max: 20, ratio };

  // Organization — 20
  let o = 0;
  const nonCat = channels.filter((c) => c.type !== 4);
  const uncategorized = nonCat.filter((c) => !c.parent_id && c.type !== 11 && c.type !== 12 && c.type !== 10);
  if (g.rules_channel_id) o += 4; else add('low', 'Organization', 'No rules channel set. Create one and set it in Server Settings → Safety / Community.');
  if (g.system_channel_id) o += 2; else add('low', 'Organization', 'No system messages channel (welcome / boost messages).');
  if (g.description) o += 2; else add('low', 'Organization', 'Server has no description.');
  o += nonCat.length ? Math.round(6 * (1 - uncategorized.length / nonCat.length)) : 6;
  if (uncategorized.length > 3) add('low', 'Organization', `${uncategorized.length} channels are not in any category.`);
  if (nonCat.length <= 100) o += 3; else add('low', 'Organization', `${nonCat.length} channels — large channel lists overwhelm new members.`);
  if (roles.length <= 75) o += 3; else add('low', 'Organization', `${roles.length} roles — consider consolidating.`);
  cat.organization = { score: o, max: 20 };

  // Customization — 20
  let c = 0;
  const tier = g.premium_tier || 0;
  const eLimit = EMOJI_LIMIT[tier];
  const staticCount = emojis.filter((e) => !e.animated).length;
  const animCount = emojis.filter((e) => e.animated).length;
  const emojiUse = (staticCount + animCount) / (eLimit * 2);
  if (g.icon) c += 4; else add('low', 'Customization', 'Server has no icon.');
  if (g.banner || g.splash) c += 3;
  c += [0, 3, 5, 6][tier];
  c += Math.round(5 * Math.min(1, emojiUse / 0.3));
  if (emojiUse < 0.1) add('low', 'Customization', `Only ${staticCount + animCount} of ${eLimit * 2} emoji slots used. Use the Emoji tab to bulk-upload.`);
  if (stickers.length) c += 2;
  cat.customization = { score: c, max: 20 };

  const total = s + a + o + c;
  const grade = total >= 85 ? 'A' : total >= 70 ? 'B' : total >= 55 ? 'C' : total >= 40 ? 'D' : 'F';
  const order = { high: 0, med: 1, low: 2 };
  findings.sort((x, y) => order[x.sev] - order[y.sev]);
  return {
    total, grade, categories: cat, findings,
    stats: {
      members, online, tier, boosts: g.premium_subscription_count || 0,
      channels: nonCat.length, categories: channels.length - nonCat.length,
      text: channels.filter((x) => x.type === 0 || x.type === 5).length,
      voice: channels.filter((x) => x.type === 2 || x.type === 13).length,
      roles: roles.length, adminRoles: adminRoles.length,
      emojiStatic: staticCount, emojiAnimated: animCount, emojiLimit: eLimit,
      stickers: stickers.length, stickerLimit: STICKER_LIMIT[tier],
    },
  };
}

// ---- Role & channel builder -------------------------------------------------
const B = (n) => 1n << BigInt(n);
const PRESETS = {
  none: 0n,
  member: B(0) | B(6) | B(10) | B(11) | B(14) | B(15) | B(16) | B(18) | B(20) | B(21) | B(26),
};
PRESETS.moderator = PRESETS.member | B(1) | B(2) | B(7) | B(13) | B(22) | B(23) | B(24) | B(27) | B(40);
PRESETS.admin = B(3);
const CHANNEL_TYPES = { text: 0, voice: 2, category: 4, announcement: 5, stage: 13, forum: 15 };
const FALLBACK_TYPE = { 5: 0, 15: 0, 13: 2 }; // these need a Community server
const VIEW = B(10).toString();
const cleanLines = (v) => (Array.isArray(v) ? v : String(v || '').split('\n')).map((s) => String(s).trim()).filter(Boolean).slice(0, 100);

async function createRoles(id, { names, color, preset, hoist, mentionable }) {
  const log = [];
  const perms = PRESETS[preset] ?? 0n;
  const col = /^#?[0-9a-f]{6}$/i.test(color || '') ? parseInt(color.replace('#', ''), 16) : 0;
  for (const name of cleanLines(names)) {
    try { await dc('POST', `/guilds/${id}/roles`, { name: name.slice(0, 100), color: col, permissions: perms.toString(), hoist: !!hoist, mentionable: !!mentionable }); log.push(`✓ Role "${name}"`); }
    catch (e) { log.push(`✗ Role "${name}": ${e.message}`); }
  }
  return log;
}

// POST that retries a Community-only channel type as a plain text/voice channel.
async function createChannel(gid, body, log) {
  try { return await dc('POST', `/guilds/${gid}/channels`, body); }
  catch (e) {
    const fb = FALLBACK_TYPE[body.type];
    if (fb === undefined) throw e;
    const ch = await dc('POST', `/guilds/${gid}/channels`, { ...body, type: fb });
    log.push(`  ("${body.name}" made as a ${fb === 2 ? 'voice' : 'text'} channel; that type needs a Community server)`);
    return ch;
  }
}

async function createChannels(id, { names, type, parent_id, topic, slowmode, private: priv, roles }) {
  const log = [];
  const t = CHANNEL_TYPES[type] ?? 0;
  for (const name of cleanLines(names)) {
    const body = { name: name.slice(0, 100), type: t };
    if (t !== 4 && /^\d+$/.test(parent_id || '')) body.parent_id = parent_id;
    if (topic && [0, 5, 15].includes(t)) body.topic = String(topic).slice(0, 1024);
    if (slowmode && [0, 15].includes(t)) body.rate_limit_per_user = Math.min(21600, Number(slowmode) || 0);
    if (priv) body.permission_overwrites = [{ id, type: 0, deny: VIEW, allow: '0' }, ...(roles || []).filter((r) => /^\d+$/.test(r)).map((r) => ({ id: r, type: 0, allow: VIEW, deny: '0' }))];
    try { await createChannel(id, body, log); log.push(`✓ ${type} "${name}"`); }
    catch (e) { log.push(`✗ ${type} "${name}": ${e.message}`); }
  }
  return log;
}

// ---- Backup & restore -------------------------------------------------------
async function toDataURI(url) {
  try {
    const r = await fetch(url); if (!r.ok) return null;
    const ct = (r.headers.get('content-type') || 'image/png').split(';')[0];
    return `data:${ct};base64,${Buffer.from(await r.arrayBuffer()).toString('base64')}`;
  } catch { return null; }
}

async function makeBackup(id, withEmojis) {
  const [g, channels, roles, emojis] = await Promise.all([
    dc('GET', `/guilds/${id}`), dc('GET', `/guilds/${id}/channels`), dc('GET', `/guilds/${id}/roles`), dc('GET', `/guilds/${id}/emojis`),
  ]);
  const bots = roles.filter((r) => r.managed && r.tags?.bot_id && r.tags.bot_id !== BOT.id)
    .map((r) => ({ id: r.tags.bot_id, name: r.name, permissions: r.permissions }));
  const backup = {
    format: 'discord-dashboard-backup', version: 1, createdAt: new Date().toISOString(),
    source: { id: g.id, name: g.name },
    settings: {
      name: g.name,
      icon: g.icon ? await toDataURI(`https://cdn.discordapp.com/icons/${g.id}/${g.icon}.${g.icon.startsWith('a_') ? 'gif' : 'png'}?size=1024`) : null,
      verification_level: g.verification_level, explicit_content_filter: g.explicit_content_filter,
      default_message_notifications: g.default_message_notifications, afk_timeout: g.afk_timeout,
      afk_channel_id: g.afk_channel_id, system_channel_id: g.system_channel_id, system_channel_flags: g.system_channel_flags,
    },
    roles: roles.filter((r) => !r.managed).sort((a, b) => b.position - a.position)
      .map((r) => ({ id: r.id, everyone: r.id === g.id, name: r.name, color: r.color, hoist: r.hoist, mentionable: r.mentionable, permissions: r.permissions, position: r.position })),
    channels: channels.filter((c) => [0, 2, 4, 5, 13, 15, 16].includes(c.type)).sort((a, b) => a.position - b.position)
      .map((c) => ({
        id: c.id, type: c.type, name: c.name, topic: c.topic || null, nsfw: !!c.nsfw, bitrate: c.bitrate, user_limit: c.user_limit,
        rate_limit_per_user: c.rate_limit_per_user || 0, parent_id: c.parent_id || null, position: c.position,
        overwrites: (c.permission_overwrites || []).filter((o) => o.type === 0).map((o) => ({ role: o.id, allow: o.allow, deny: o.deny })),
      })),
    emojis: [],
    bots,
  };
  if (withEmojis) {
    for (const e of emojis) {
      const image = await toDataURI(`https://cdn.discordapp.com/emojis/${e.id}.${e.animated ? 'gif' : 'png'}`);
      if (image) backup.emojis.push({ name: e.name, animated: !!e.animated, image });
    }
  }
  return backup;
}

// Restores run as background jobs; the page polls /api/jobs/:id for progress.
const jobs = new Map();
function startJob(fn) {
  const job = { id: require('crypto').randomUUID(), log: [], step: '', done: false, error: null };
  jobs.set(job.id, job);
  fn(job).catch((e) => { job.error = e.message; job.log.push('✗ Stopped: ' + e.message); }).finally(() => { job.done = true; job.step = 'Finished'; });
  return job;
}
// Like dc(), but waits out long rate limits (emoji uploads can be several minutes).
async function dcWait(job, ...args) {
  for (;;) {
    try { return await dc(...args); }
    catch (e) {
      if (e.status !== 429) throw e;
      job.log.push(`… Discord rate limit, waiting ${Math.ceil(e.retry_after)}s`);
      await sleep(e.retry_after * 1000 + 500);
    }
  }
}

async function runRestore(job, gid, bk, opt) {
  if (bk?.format !== 'discord-dashboard-backup') throw httpError(400, 'That file is not a dashboard backup.');
  const [g, roles0, channels0, member] = await Promise.all([dc('GET', `/guilds/${gid}`), dc('GET', `/guilds/${gid}/roles`), dc('GET', `/guilds/${gid}/channels`), dc('GET', `/guilds/${gid}/members/${BOT.id}`)]);
  const botTop = Math.max(0, ...roles0.filter((r) => member.roles.includes(r.id)).map((r) => r.position));
  const roleMap = { [bk.source.id]: gid };
  const chanMap = {};
  const L = (s) => job.log.push(s);

  if (opt.wipeChannels) {
    job.step = 'Deleting existing channels';
    for (const c of channels0) { try { await dcWait(job, 'DELETE', `/channels/${c.id}`); } catch (e) { L(`✗ Couldn't delete #${c.name}: ${e.message}`); } }
    L(`✓ Deleted ${channels0.length} existing channels`);
  }
  if (opt.wipeRoles) {
    job.step = 'Deleting existing roles';
    const del = roles0.filter((r) => r.id !== gid && !r.managed && r.position < botTop);
    for (const r of del) { try { await dcWait(job, 'DELETE', `/guilds/${gid}/roles/${r.id}`); } catch (e) { L(`✗ Couldn't delete role ${r.name}: ${e.message}`); } }
    L(`✓ Deleted ${del.length} existing roles`);
  }

  // Roles that already exist here with the same name are reused, so a second restore doesn't duplicate them.
  const byName = new Map((opt.wipeRoles ? [] : roles0).filter((r) => !r.managed && r.id !== gid).map((r) => [r.name.toLowerCase(), r.id]));
  for (const r of bk.roles) if (!r.everyone && byName.has(r.name.toLowerCase())) roleMap[r.id] = byName.get(r.name.toLowerCase());

  if (opt.roles) {
    job.step = 'Creating roles';
    const ev = bk.roles.find((r) => r.everyone);
    if (ev) { try { await dcWait(job, 'PATCH', `/guilds/${gid}/roles/${gid}`, { permissions: ev.permissions }); L('✓ Copied @everyone permissions'); } catch (e) { L(`✗ @everyone permissions: ${e.message}`); } }
    // New roles land at the bottom, so creating highest-first keeps the original order.
    for (const r of bk.roles.filter((x) => !x.everyone).sort((a, b) => b.position - a.position)) {
      if (roleMap[r.id]) { L(`- Role ${r.name} already exists, reused`); continue; }
      try {
        const nr = await dcWait(job, 'POST', `/guilds/${gid}/roles`, { name: r.name, color: r.color, hoist: r.hoist, mentionable: r.mentionable, permissions: r.permissions });
        roleMap[r.id] = nr.id; L(`✓ Role ${r.name}`);
      } catch (e) {
        // Usually: the bot can't grant a permission it doesn't have. Retry without permissions so the role still exists.
        try { const nr = await dcWait(job, 'POST', `/guilds/${gid}/roles`, { name: r.name, color: r.color, hoist: r.hoist, mentionable: r.mentionable }); roleMap[r.id] = nr.id; L(`⚠ Role ${r.name} created without permissions (${e.message})`); }
        catch (e2) { L(`✗ Role ${r.name}: ${e2.message}`); }
      }
    }
  }

  if (opt.channels) {
    job.step = 'Creating channels';
    const overwrites = (c) => c.overwrites.filter((o) => roleMap[o.role]).map((o) => ({ id: roleMap[o.role], type: 0, allow: o.allow, deny: o.deny }));
    const ordered = [...bk.channels.filter((c) => c.type === 4), ...bk.channels.filter((c) => c.type !== 4)];
    for (const c of ordered) {
      const body = { name: c.name, type: c.type, position: c.position, nsfw: c.nsfw, permission_overwrites: overwrites(c) };
      if (c.type !== 4 && c.parent_id && chanMap[c.parent_id]) body.parent_id = chanMap[c.parent_id];
      if (c.topic && [0, 5, 15, 16].includes(c.type)) body.topic = c.topic;
      if ([0, 15, 16].includes(c.type) && c.rate_limit_per_user) body.rate_limit_per_user = c.rate_limit_per_user;
      if ([2, 13].includes(c.type)) { body.user_limit = c.user_limit || 0; if (c.bitrate) body.bitrate = Math.min(c.bitrate, [96000, 128000, 256000, 384000][g.premium_tier || 0]); }
      try { chanMap[c.id] = (await createChannel(gid, body, job.log).catch(async (e) => {
        if (body.type === 16) return createChannel(gid, { ...body, type: 0 }, job.log); throw e;
      })).id; L(`✓ ${c.type === 4 ? 'Category' : 'Channel'} ${c.name}`); }
      catch (e) { L(`✗ ${c.name}: ${e.message}`); }
    }
  }

  if (opt.settings) {
    job.step = 'Copying settings';
    const s = bk.settings || {};
    const body = {
      verification_level: s.verification_level, explicit_content_filter: s.explicit_content_filter,
      default_message_notifications: s.default_message_notifications, afk_timeout: s.afk_timeout, system_channel_flags: s.system_channel_flags,
    };
    if (s.afk_channel_id && chanMap[s.afk_channel_id]) body.afk_channel_id = chanMap[s.afk_channel_id];
    if (s.system_channel_id && chanMap[s.system_channel_id]) body.system_channel_id = chanMap[s.system_channel_id];
    if (opt.nameIcon) { if (s.name) body.name = s.name; if (s.icon) body.icon = s.icon; }
    for (const k of Object.keys(body)) if (body[k] === undefined || body[k] === null) delete body[k];
    try { await dcWait(job, 'PATCH', `/guilds/${gid}`, body); L('✓ Server settings copied'); }
    catch (e) {
      // An animated icon needs boost level 1; retry without the icon.
      if (body.icon) { delete body.icon; try { await dcWait(job, 'PATCH', `/guilds/${gid}`, body); L(`⚠ Settings copied, icon skipped (${e.message})`); } catch (e2) { L(`✗ Settings: ${e2.message}`); } }
      else L(`✗ Settings: ${e.message}`);
    }
  }

  if (opt.emojis && bk.emojis?.length) {
    job.step = 'Uploading emojis';
    const existing = new Set((await dc('GET', `/guilds/${gid}/emojis`)).map((e) => e.name.toLowerCase()));
    let n = 0;
    for (const e of bk.emojis) {
      if (existing.has(e.name.toLowerCase())) { L(`- Emoji :${e.name}: already exists, skipped`); continue; }
      try { await dcWait(job, 'POST', `/guilds/${gid}/emojis`, { name: e.name, image: e.image }); n++; job.step = `Uploading emojis (${n}/${bk.emojis.length})`; }
      catch (err) { L(`✗ Emoji :${e.name}: ${err.message}`); if (err.code === 30008) { L('✗ No emoji slots left, stopping emoji upload'); break; } }
    }
    L(`✓ Uploaded ${n} emojis`);
  }
  L(bk.bots?.length ? `ℹ ${bk.bots.length} bot(s) in this backup need to be invited by hand. Use the invite buttons on the page.` : 'ℹ Done.');
}
const httpError = (status, msg) => Object.assign(new Error(msg), { status });

// ---- Giveaways (reaction-based) ----------------------------------------------
// Members enter by reacting 🎉. Discord stores the reactions, so nothing has to be running
// while a giveaway is open: when it's due (or as soon as the dashboard is back on, if this PC was
// off), the bot reads the reactions over plain REST and picks a winner.
const { randomInt, randomUUID } = require('crypto');
const GW_FILE = path.join(__dirname, 'giveaways.json');
const GIVE = { minPrize: 100_000, maxPrize: 1_000_000, minMinutes: 60, maxMinutes: 24 * 60, emoji: '🎉' };
const EMOJI = encodeURIComponent(GIVE.emoji);
const LATE_MS = 5 * 60_000;
let giveaways = [];
try { giveaways = JSON.parse(fs.readFileSync(GW_FILE, 'utf8')).giveaways || []; } catch {}
let saveTimer = null;
function saveGiveaways(now) {
  clearTimeout(saveTimer);
  const write = () => {
    try { fs.writeFileSync(GW_FILE + '.tmp', JSON.stringify({ giveaways })); fs.renameSync(GW_FILE + '.tmp', GW_FILE); }
    catch (e) { console.log('Could not save giveaways:', e.message); }
  };
  if (now) write(); else saveTimer = setTimeout(write, 3000);
}
const isLive = (g) => !g.endedAt && !g.cancelled;
const money = (g) => `💰 ${g.prize.toLocaleString('en-US')}${g.label ? ' ' + g.label : ''}`;
const ts = (ms, f) => `<t:${Math.floor(ms / 1000)}:${f}>`;
const wasLate = (g) => g.endedAt && !g.cancelled && g.endedAt - g.endsAt > LATE_MS;

function gwMessage(g) {
  const lines = g.cancelled
    ? [`**Prize:** ${money(g)}`, '**This giveaway was cancelled.**']
    : g.endedAt
      ? [`**Prize:** ${money(g)}`, `**Winner:** ${g.winner ? `<@${g.winner}>` : 'nobody entered'}`, `**Ended:** ${ts(g.endedAt, 'R')}`, `**Entries:** ${g.entrants.length}`,
        ...(wasLate(g) ? [`-# Was due ${ts(g.endsAt, 'f')}; the host was offline, so it ended when it came back online.`] : [])]
      : [`**Prize:** ${money(g)}`, `**Ends:** ${ts(g.endsAt, 'R')} (${ts(g.endsAt, 'f')})`, '', `React with ${GIVE.emoji} to enter!`];
  const live = isLive(g);
  return {
    embeds: [{
      title: g.cancelled ? 'Giveaway cancelled' : live ? '🎉 GIVEAWAY 🎉' : '🎉 Giveaway ended',
      description: lines.join('\n'), color: live ? 0xf2b84b : g.cancelled ? 0x8a92a6 : 0x3ecf8e,
      footer: { text: live ? `React ${GIVE.emoji} to enter · ends` : 'Ended' }, timestamp: new Date(live ? g.endsAt : g.endedAt).toISOString(),
    }],
    components: [], // removes the old Enter button from giveaways posted before the switch to reactions
    allowed_mentions: { parse: [] },
  };
}

// Everyone (except bots) who reacted 🎉, plus anyone who entered with the old Enter button.
const GONE = [10003, 10008]; // unknown channel / unknown message
async function fetchEntrants(g) {
  const ids = new Set(g.entrants || []);
  let after = '0';
  for (;;) {
    const page = await dc('GET', `/channels/${g.channelId}/messages/${g.messageId}/reactions/${EMOJI}?limit=100&after=${after}`);
    for (const u of page) if (!u.bot) { ids.add(u.id); g.names[u.id] = u.global_name || u.username; }
    if (page.length < 100) break;
    after = page[page.length - 1].id;
  }
  return [...ids];
}

// Live entry counts for the dashboard (cached so the 15s page refresh doesn't hit rate limits).
const countCache = new Map();
async function liveCount(g) {
  const c = countCache.get(g.id);
  if (c && Date.now() - c.at < 30_000) return c.n;
  try {
    const m = await dc('GET', `/channels/${g.channelId}/messages/${g.messageId}`);
    const r = (m.reactions || []).find((x) => x.emoji?.name === GIVE.emoji && !x.emoji.id);
    const n = r ? r.count - (r.me ? 1 : 0) : 0;
    countCache.set(g.id, { n, at: Date.now() });
    return n;
  } catch { return c ? c.n : null; }
}

const endTimers = new Map();
function scheduleEnd(g, delay = g.endsAt - Date.now()) {
  clearTimeout(endTimers.get(g.id));
  if (!isLive(g)) return endTimers.delete(g.id);
  endTimers.set(g.id, setTimeout(() => finishGiveaway(g).catch((e) => {
    console.log(`Giveaway ${g.id} couldn't end yet (${e.message}); retrying in 1 minute`);
    scheduleEnd(g, 60_000);
  }), Math.max(0, Math.min(delay, 2 ** 31 - 1))));
}
// After connecting (e.g. the PC was just switched on), end anything that came due while it was off.
function catchUpGiveaways() {
  for (const g of giveaways) if (isLive(g) && g.endsAt <= Date.now()) scheduleEnd(g, 0);
}

async function hostGiveaway(guildId, { channelId, label }) {
  if (!/^\d+$/.test(channelId || '')) throw httpError(400, 'Pick a channel.');
  const ch = await dc('GET', `/channels/${channelId}`);
  if (ch.guild_id !== guildId) throw httpError(400, 'That channel is not in this server.');
  const now = Date.now();
  const g = {
    id: randomUUID(), guildId, channelId, messageId: null, mode: 'reaction',
    prize: randomInt(GIVE.minPrize / 1000, GIVE.maxPrize / 1000 + 1) * 1000, // 100,000 to 1,000,000 in steps of 1,000
    label: String(label || '').trim().slice(0, 40),
    startedAt: now, endsAt: now + randomInt(GIVE.minMinutes, GIVE.maxMinutes + 1) * 60_000, // 1h to 24h
    entrants: [], names: {}, endedAt: null, winner: null, pastWinners: [], cancelled: false,
  };
  const msg = await dc('POST', `/channels/${channelId}/messages`, gwMessage(g));
  g.messageId = msg.id;
  giveaways.push(g); saveGiveaways(true); scheduleEnd(g);
  await dc('PUT', `/channels/${channelId}/messages/${msg.id}/reactions/${EMOJI}/@me`)
    .catch((e) => console.log(`Couldn't add the ${GIVE.emoji} reaction (needs Add Reactions): ${e.message}`));
  return g;
}

async function finishGiveaway(g, reroll = false) {
  if (!TOKEN) throw new Error('bot not connected');
  let gone = false;
  if (!reroll) {
    try { g.entrants = await fetchEntrants(g); }
    catch (e) { if (GONE.includes(e.code)) gone = true; else throw e; } // network down etc.: retry later
  }
  const pool = g.entrants.filter((u) => !g.pastWinners.includes(u));
  if (reroll && !pool.length) throw httpError(400, 'No other entrants left to reroll to.');
  const winner = pool.length ? pool[randomInt(pool.length)] : null;
  g.winner = winner; if (winner) g.pastWinners.push(winner);
  g.endedAt = g.endedAt || Date.now();
  clearTimeout(endTimers.get(g.id)); endTimers.delete(g.id); countCache.delete(g.id);
  saveGiveaways(true);
  if (gone) { console.log(`Giveaway ${g.id}: its message or channel was deleted, so it ended with no winner.`); return g; }
  await dc('PATCH', `/channels/${g.channelId}/messages/${g.messageId}`, gwMessage(g)).catch((e) => console.log('Giveaway edit failed:', e.message));
  await dc('POST', `/channels/${g.channelId}/messages`, {
    content: winner
      ? `🎉 ${reroll ? 'Reroll! ' : ''}Congratulations <@${winner}>, you won **${money(g)}**!`
      : `The giveaway for **${money(g)}** ended. Nobody reacted ${GIVE.emoji}, so there's no winner.`,
    message_reference: { message_id: g.messageId, fail_if_not_exists: false },
    allowed_mentions: { users: winner ? [winner] : [] },
  }).catch((e) => console.log('Winner announcement failed:', e.message));
  return g;
}

async function cancelGiveaway(g) {
  g.cancelled = true; g.endedAt = Date.now();
  clearTimeout(endTimers.get(g.id)); endTimers.delete(g.id);
  saveGiveaways(true);
  await dc('PATCH', `/channels/${g.channelId}/messages/${g.messageId}`, gwMessage(g)).catch(() => {});
  return g;
}

const giveawayView = (g, entrants) => ({
  id: g.id, channelId: g.channelId, messageId: g.messageId, prize: g.prize, label: g.label,
  startedAt: g.startedAt, endsAt: g.endsAt, endedAt: g.endedAt, cancelled: g.cancelled, late: !!wasLate(g),
  winner: g.winner, winnerName: g.winner ? g.names[g.winner] || null : null,
  entrants: entrants ?? g.entrants.length,
  rerollsLeft: g.entrants.filter((u) => !g.pastWinners.includes(u)).length,
});
function findGiveaway(id) { const g = giveaways.find((x) => x.id === id); if (!g) throw httpError(404, 'Giveaway not found'); return g; }
for (const g of giveaways) scheduleEnd(g); // resume timers after a restart (overdue ones end once the bot connects)

// ---- Remembered token (opt-in) so the dashboard can reconnect by itself after a reboot ----
const TOKEN_FILE = path.join(__dirname, '.bot-token');
if (!TOKEN) { try { TOKEN = fs.readFileSync(TOKEN_FILE, 'utf8').trim() || null; } catch {} }
const tokenRemembered = () => fs.existsSync(TOKEN_FILE);

// ---- HTTP server ------------------------------------------------------------
function send(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function readBody(req, limit = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(Object.assign(new Error('Body too large'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); } catch { reject(Object.assign(new Error('Bad JSON'), { status: 400 })); } });
  });
}

async function connect(token) {
  const prev = TOKEN;
  TOKEN = token.trim().replace(/^Bot\s+/i, '');
  try {
    const me = await dc('GET', '/users/@me');
    if (!me.bot) throw Object.assign(new Error('That is not a bot token. Use a token from the Discord Developer Portal → your app → Bot.'), { status: 400 });
    BOT = me;
    catchUpGiveaways();
    return me;
  } catch (e) { TOKEN = prev; throw e; }
}

const routes = [
  ['GET', /^\/api\/status$/, async () => ({ connected: !!BOT, bot: BOT, remembered: tokenRemembered() })],
  ['POST', /^\/api\/connect$/, async (req) => {
    const { token, remember } = await readBody(req);
    if (!token) throw Object.assign(new Error('Token required'), { status: 400 });
    const me = await connect(token);
    if (remember) fs.writeFileSync(TOKEN_FILE, TOKEN, { mode: 0o600 });
    else fs.rmSync(TOKEN_FILE, { force: true });
    return { connected: true, bot: me, remembered: tokenRemembered() };
  }],
  ['POST', /^\/api\/disconnect$/, async () => { TOKEN = null; BOT = null; fs.rmSync(TOKEN_FILE, { force: true }); return { connected: false }; }],
  ['GET', /^\/api\/guilds$/, async () => dc('GET', '/users/@me/guilds?with_counts=true')],
  ['GET', /^\/api\/guild\/(\d+)$/, async (_req, [id]) => {
    const [g, channels, roles, emojis, stickers, member] = await Promise.all([
      dc('GET', `/guilds/${id}?with_counts=true`), dc('GET', `/guilds/${id}/channels`), dc('GET', `/guilds/${id}/roles`),
      dc('GET', `/guilds/${id}/emojis`), dc('GET', `/guilds/${id}/stickers`).catch(() => []),
      dc('GET', `/guilds/${id}/members/${BOT.id}`),
    ]);
    const perms = memberPerms(g, roles, member);
    const all = perms === -1n || has(perms, 'ADMINISTRATOR');
    return {
      guild: g, channels, roles: roles.sort((a, b) => b.position - a.position), emojis, stickers,
      canManageEmojis: all || has(perms, 'MANAGE_EXPRESSIONS') || has(perms, 'CREATE_EXPRESSIONS'),
      canDeleteEmojis: all || has(perms, 'MANAGE_EXPRESSIONS'),
      health: healthReport(g, channels, roles, emojis, stickers),
    };
  }],
  ['POST', /^\/api\/guild\/(\d+)\/emojis$/, async (req, [id]) => {
    const { name, image } = await readBody(req);
    if (!/^[A-Za-z0-9_]{2,32}$/.test(name || '')) throw Object.assign(new Error('Name must be 2–32 letters, numbers or underscores'), { status: 400 });
    if (!/^data:image\/(png|jpeg|gif|webp|avif);base64,/.test(image || '')) throw Object.assign(new Error('Image must be a PNG/JPEG/GIF/WebP data URI'), { status: 400 });
    return dc('POST', `/guilds/${id}/emojis`, { name, image });
  }],
  ['PATCH', /^\/api\/guild\/(\d+)\/emojis\/(\d+)$/, async (req, [id, eid]) => { const { name } = await readBody(req); return dc('PATCH', `/guilds/${id}/emojis/${eid}`, { name }); }],
  ['DELETE', /^\/api\/guild\/(\d+)\/emojis\/(\d+)$/, async (_req, [id, eid]) => { await dc('DELETE', `/guilds/${id}/emojis/${eid}`); return { ok: true }; }],
  ['POST', /^\/api\/guild\/(\d+)\/roles$/, async (req, [id]) => ({ log: await createRoles(id, await readBody(req)) })],
  ['POST', /^\/api\/guild\/(\d+)\/channels$/, async (req, [id]) => ({ log: await createChannels(id, await readBody(req)) })],
  ['GET', /^\/api\/guild\/(\d+)\/backup$/, async (req, [id]) => {
    const withEmojis = new URL(req.url, 'http://x').searchParams.get('emojis') === '1';
    const bk = await makeBackup(id, withEmojis);
    const date = bk.createdAt.slice(0, 10);
    return { __download: `${bk.source.name.replace(/[^\w-]+/g, '_').slice(0, 60)}-backup-${date}.json`, body: JSON.stringify(bk, null, 2) };
  }],
  ['POST', /^\/api\/guild\/(\d+)\/restore$/, async (req, [id]) => {
    const { backup, options } = await readBody(req, 64 * 1024 * 1024);
    const job = startJob((j) => runRestore(j, id, backup, options || {}));
    return { job: job.id };
  }],
  ['GET', /^\/api\/guild\/(\d+)\/giveaways$/, async (_req, [id]) => {
    const list = giveaways.filter((g) => g.guildId === id).sort((a, b) => b.startedAt - a.startedAt).slice(0, 50);
    return { rules: GIVE, list: await Promise.all(list.map(async (g) => giveawayView(g, isLive(g) ? await liveCount(g) : undefined))) };
  }],
  ['POST', /^\/api\/guild\/(\d+)\/giveaways$/, async (req, [id]) => giveawayView(await hostGiveaway(id, await readBody(req)))],
  ['POST', /^\/api\/giveaways\/([\w-]+)\/end$/, async (_req, [gid]) => { const g = findGiveaway(gid); if (!isLive(g)) throw httpError(400, 'Already ended.'); return giveawayView(await finishGiveaway(g)); }],
  ['POST', /^\/api\/giveaways\/([\w-]+)\/reroll$/, async (_req, [gid]) => { const g = findGiveaway(gid); if (isLive(g) || g.cancelled) throw httpError(400, 'Only ended giveaways can be rerolled.'); return giveawayView(await finishGiveaway(g, true)); }],
  ['POST', /^\/api\/giveaways\/([\w-]+)\/cancel$/, async (_req, [gid]) => { const g = findGiveaway(gid); if (!isLive(g)) throw httpError(400, 'Already ended.'); return giveawayView(await cancelGiveaway(g)); }],
  ['GET', /^\/api\/jobs\/([\w-]+)$/, async (_req, [jid]) => {
    const j = jobs.get(jid); if (!j) throw httpError(404, 'Job not found');
    return { step: j.step, done: j.done, error: j.error, log: j.log };
  }],
];

const server = http.createServer(async (req, res) => {
  // Only accept requests addressed to this machine (blocks DNS-rebinding / other sites poking the API).
  const host = (req.headers.host || '').split(':')[0];
  if (!['localhost', '127.0.0.1'].includes(host)) { res.writeHead(403); return res.end('Forbidden'); }
  const url = new URL(req.url, `http://${req.headers.host}`);

  if (url.pathname.startsWith('/api/')) {
    if (req.method !== 'GET' && req.headers['x-dashboard'] !== '1') return send(res, 403, { error: 'Missing X-Dashboard header' });
    for (const [m, re, fn] of routes) {
      const match = req.method === m && url.pathname.match(re);
      if (match) {
        try {
          const out = await fn(req, match.slice(1));
          if (out && out.__download) {
            res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': `attachment; filename="${out.__download}"`, 'Cache-Control': 'no-store' });
            return res.end(out.body);
          }
          return send(res, 200, out);
        }
        catch (e) { return send(res, e.status || 500, { error: e.message, retry_after: e.retry_after, code: e.code }); }
      }
    }
    return send(res, 404, { error: 'Not found' });
  }

  const file = path.join(__dirname, 'public', url.pathname === '/' ? 'index.html' : path.normalize(url.pathname));
  if (!file.startsWith(path.join(__dirname, 'public'))) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };
    res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' });
    res.end(buf);
  });
});

(async () => {
  server.on('error', (e) => {
    if (e.code === 'EADDRINUSE') { console.log(`The dashboard is already running → http://localhost:${PORT}`); process.exit(0); }
    throw e;
  });
  server.listen(PORT, HOST, () => console.log(`Discord dashboard running → http://localhost:${PORT}`));
  // Saved/env token: connect now. Right after boot the network may not be up yet, so keep retrying.
  if (TOKEN) {
    for (let wait = 5_000; ; wait = Math.min(wait * 2, 60_000)) {
      try { await connect(TOKEN); console.log(`Connected as ${BOT.username}`); break; }
      catch (e) {
        if (e.status === 401 || e.status === 400) { console.log('Saved token rejected:', e.message); TOKEN = null; break; }
        console.log(`Can't reach Discord yet (${e.message}); retrying in ${wait / 1000}s`); await sleep(wait);
      }
    }
  }
})();
