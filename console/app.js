"use strict";
const $ = (id) => document.getElementById(id),
  all = (sel) => Array.from(document.querySelectorAll(sel));
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[c],
  );
const num = (n) => Number(n).toLocaleString("en-US");
const zone = initClock();
const wall = (t) => zone().wall(t);
const stamp = (t) => wall(t).slice(5, 19).replace("T", " ");
const clock = (t) => wall(t).slice(11, 19);
const offset = (t) => zone().suffix(t);
const when = (t) => stamp(t) + " " + offset(t);
const region = () => zone().name.replaceAll("_", " ");

function displayTime(t, compact = false) {
  const iso = new Date(t * 1000).toISOString();
  const text = compact ? stamp(t).slice(0, 11) : stamp(t);
  const different = offset(data.start) !== offset(data.end) || offset(t) !== offset(data.end);
  return (
    '<time datetime="' +
    iso +
    '" title="' +
    when(t) +
    '">' +
    text +
    (different ? " " + offset(t) : "") +
    "</time>"
  );
}

function refreshStamp(t) {
  $("stamp").textContent = paused ? "Paused" : clock(t) + " " + offset(t);
}
const duration = (n) =>
  n >= 86400
    ? Math.floor(n / 86400) + "d " + Math.floor((n / 3600) % 24) + "h"
    : n >= 3600
      ? Math.floor(n / 3600) + "h " + Math.floor((n / 60) % 60) + "m"
      : n >= 60
        ? Math.floor(n / 60) + "m " + (n % 60) + "s"
        : n + "s";
const user = (v) => (v === "[empty]" ? "Empty username" : v);
const icon = (path) => '<svg viewBox="0 0 24 24" aria-hidden="true">' + path + "</svg>";
const glyphs = {
  pause: '<path d="M8 5v14m8-14v14" stroke-width="2.7"/>',
  play: '<path d="M6 4l13 8-13 8z"/>',
  moon: '<path d="M20.4 14.6A9 9 0 019.4 3.6a9 9 0 1011 11z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 1v4m0 14v4M1 12h4m14 0h4M4 4l3 3m10 10 3 3M4 20l3-3M17 7l3-3"/>',
  range: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M7 2v6m10-6v6M3 10h18"/>',
};
const views = {
  overview: "SSH activity",
  incidents: "Incidents",
  events: "Event log",
  bans: "Fail2Ban",
  pipeline: "Pipeline",
};
const periods = {
  "1h": 3600,
  "24h": 86400,
  "7d": 604800,
  "30d": 2592000,
  "90d": 7776000,
};
const outcomes = {
  invalid: "Invalid user",
  failed: "Auth failure",
  limit: "Attempt limit",
};
const levels = ["Observed", "High", "Critical"];
const paint = ["--bar", "--high", "--critical"];
const refreshMs = 10000;
let snapshot, readerSnapshot, pendingQuery, linkedIncident;
let params,
  view,
  data,
  logs,
  request,
  paused = false,
  selection = -1,
  visible = [true, true, true],
  geometry;
const filterKeys = ["ip", "username", "country", "asn", "q", "severity", "outcome"];

function html(id, content) {
  const node = $(id);
  if (node.lastMarkup === content) return;
  node.lastMarkup = content;
  node.innerHTML = content;
}

function palette() {
  const dark = doc.dataset.theme === "dark";
  $("theme").innerHTML = icon(dark ? glyphs.sun : glyphs.moon);
  $("theme").title = dark ? "Light mode" : "Dark mode";
  $("theme").setAttribute("aria-label", $("theme").title);
}
$("theme").onclick = () => {
  doc.dataset.theme = doc.dataset.theme === "dark" ? "light" : "dark";
  try {
    localStorage.setItem("sshwatch-theme", doc.dataset.theme);
  } catch {}
  palette();
  draw();
};
palette();
$("range").innerHTML = icon(glyphs.range);

function url(updates = {}) {
  const p = new URLSearchParams(params);
  for (const [key, value] of Object.entries(updates))
    if (value === null || value === undefined || value === "") p.delete(key);
    else p.set(key, value);
  return "?" + p;
}

function go(changes, scroll = true) {
  history.pushState(
    null,
    "",
    url({
      page: null,
      incident: null,
      ...changes,
    }),
  );
  route();
  if (scroll) window.scrollTo(0, 0);
}

function switchView(name) {
  const changes = {
    view: name,
  };
  if (name === "bans")
    for (const k of ["username", "severity", "q", "outcome"]) changes[k] = null;
  go(changes);
}

function route() {
  $("drawer").close();
  params = new URLSearchParams(location.search);
  view = params.get("view") || "overview";
  if (!Object.hasOwn(views, view)) view = "overview";
  linkedIncident = view === "incidents" ? params.get("incident") : null;
  $("fixedRange").hidden = view !== "pipeline";
  $("toolbar").classList.toggle("system", view === "pipeline");
  document.title = views[view] + " · SSHWatch";
  $("title").textContent = views[view];
  $("toolbar").removeAttribute("inert");
  for (const name of Object.keys(views)) $(name).hidden = true;
  all("nav a").forEach((a) => {
    if (a.dataset.view === view) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  all("[data-period]").forEach(
    (b) =>
      (b.ariaPressed = String(
        !params.has("start") && b.dataset.period === (params.get("period") || "24h"),
      )),
  );
  $("range").ariaPressed = String(params.has("start"));
  $("custom").hidden = true;
  for (const k of filterKeys) $("search").elements[k].value = params.get(k) || "";
  const chips = filterKeys
    .filter((k) => params.has(k))
    .map(
      (k) =>
        '<button data-clear="' + k + '">' + esc(k) + " = " + esc(params.get(k)) + " ×</button>",
    );
  if (
    params.has("start") &&
    Number.isFinite(+params.get("start")) &&
    +params.get("start") < 1e10 &&
    +params.get("start") >= 0
  ) {
    const end = Number(params.get("end"));
    if (end > 0 && end < 1e10)
      chips.unshift(
        '<button data-clear="start">' +
          when(+params.get("start")) +
          " – " +
          when(end) +
          " ×</button>",
      );
  }
  if (chips.length > 1) chips.push('<button data-clear="all">Reset</button>');
  $("filters").hidden = !chips.length || view === "pipeline";
  html("filters", chips.join(""));
  selection = -1;
  geometry = null;
  visible = [true, true, true];
  load(true);
}
window.onpopstate = route;
$("morefilters").onclick = () => {
  const open = $("search").classList.toggle("expanded");
  $("morefilters").ariaExpanded = String(open);
  $("morefilters").textContent = open ? "Filters −" : "Filters +";
};
$("pause").onclick = () => {
  paused = !paused;
  updateButton();
  if (!paused) load();
  else if ($("results").getAttribute("aria-busy") !== "true") request?.abort();
};

function updateButton() {
  $("pause").innerHTML = icon(paused ? glyphs.play : glyphs.pause);
  $("pause").title = paused ? "Resume updates" : "Pause updates";
  $("pause").setAttribute("aria-label", $("pause").title);
  if (paused) $("stamp").textContent = "Paused";
}
updateButton();
$("range").onclick = () => {
  $("custom").hidden = !$("custom").hidden;
  const end = data?.end || Math.floor(Date.now() / 1000);
  $("custom").elements.start.value = wall(data?.start || end - 86400).slice(0, 16);
  $("custom").elements.end.value = wall(end).slice(0, 16);
};
$("custom").onsubmit = (e) => {
  e.preventDefault();
  const start = zone().instants(e.currentTarget.elements.start.value)[0];
  const last = zone().instants(e.currentTarget.elements.end.value).at(-1);
  if (start === undefined || last === undefined)
    return notice("That local time does not exist in " + region() + ". Choose another minute.");
  const end = last + 59;
  if (end < start || end - start >= 90 * 86400)
    return notice("Use a start before the end and select at most 90 days.");
  go({
    start,
    end,
    period: null,
  });
};
$("cancel").onclick = () => ($("custom").hidden = true);
$("search").onsubmit = (e) => {
  e.preventDefault();
  const filters = Object.fromEntries(new FormData(e.target));
  $("search").classList.remove("expanded");
  $("morefilters").ariaExpanded = "false";
  $("morefilters").textContent = "Filters +";
  filters.country = filters.country.trim().toUpperCase();
  for (const k in filters) filters[k] = filters[k].trim();
  go(
    {
      ...filters,
      end: params.has("start") ? params.get("end") : null,
    },
    false,
  );
};
async function copyLink(button, changes) {
  const link = new URL(url(changes), location.href).href;
  try {
    await navigator.clipboard.writeText(link);
    const label = button.dataset.label || button.textContent;
    button.dataset.label = label;
    button.textContent = "Copied";
    setTimeout(() => (button.textContent = label), 1800);
  } catch {
    prompt("Copy this link", link);
  }
}

$("share").onclick = () =>
  copyLink($("share"), { start: data.start, end: data.end, period: null });

function page(n) {
  go(
    {
      page: n > 1 ? n : null,
      end: n > 1 || params.has("start") ? data.end : null,
    },
    false,
  );
  $("eventcount").scrollIntoView();
}
$("prev").onclick = () => page(Math.max(1, +(params.get("page") || 1) - 1));
$("next").onclick = () => page(+(params.get("page") || 1) + 1);

function notice(message) {
  $("notice").hidden = !message;
  $("notice").textContent = message;
}
function render() {
  if (view === "pipeline") return renderPipeline(readerSnapshot.report);
  data = snapshot.report;
  logs = snapshot.logs;
  const waitingForRows = view === "events" && !logs;
  $("results").setAttribute("aria-busy", String(waitingForRows));
  $(view).hidden = false;
  $("focus").hidden = true;
  if (waitingForRows) $("stamp").textContent = "Loading…";
  else refreshStamp(data.now);
  notice(!data.live ? "No recent check-in from the reader. Showing recorded events." : "");
  $("coverage").textContent =
    data.start < data.coverage
      ? "First journal entry " + when(data.coverage) + ". Earlier activity is unknown."
      : "";
  if (view === "overview") {
    if (params.has("ip")) focusIP();
    overview();
  }
  if (view === "incidents") {
    incidents();
    if (linkedIncident) {
      const index = data.incidents.findIndex((row) => identity(row) === linkedIncident);
      linkedIncident = null;
      if (index >= 0) inspect(index);
      else
        drawer(
          "Incident unavailable",
          "<p>No incident matches this link in the retained history.</p>",
        );
    }
  }
  if (view === "events" && logs) {
    const p = new URLSearchParams(snapshot.query);
    p.set("end", data.end);
    events(p);
  }
  if (view === "bans") bans();
  html(
    "countrylist",
    data.countries
      .map(([code, name]) => '<option value="' + esc(code) + '">' + esc(name) + "</option>")
      .join(""),
  );
}

async function load(navigating = false) {
  // The four activity views can share one report. The reader has its own
  // clock and must stay accessible even when a report query fails.
  const system = view === "pipeline";
  const p = new URLSearchParams(system ? "" : params);
  p.delete("view");
  p.delete("incident");
  p.sort();
  const query = system ? "pipeline" : p.toString();
  const cached = system ? readerSnapshot : snapshot;
  const matches = query === cached?.query;
  const available = matches && (view !== "events" || snapshot.logs);
  const reuse =
    navigating && matches && (paused || performance.now() - cached.receivedAt < refreshMs);
  if (navigating) {
    if (matches) render();
    else {
      $("results").setAttribute("aria-busy", "true");
      $("stamp").textContent = "Loading…";
      $("coverage").textContent = "";
      notice("");
    }
  }
  // A pending report can finish for the latest tab without restarting the query.
  if (request && !request.signal.aborted && query === pendingQuery) return;
  request?.abort();
  if (reuse && available) return;
  pendingQuery = query;
  const task = (request = new AbortController());
  const timeout = setTimeout(() => task.abort("timeout"), 12000);
  async function get(endpoint) {
    const r = await fetch("/api/" + endpoint + "?" + p, {
      signal: task.signal,
      cache: "no-store",
    });
    if (!r.ok)
      throw Error(
        r.status === 422
          ? "Check your IP, dates and filters. The maximum range is 90 days."
          : "Data unavailable. Retrying in ten seconds.",
      );
    return r.json();
  }
  let fetchingLog = false;
  try {
    if (system) {
      const report = await get("pipeline");
      if (task === request && !task.signal.aborted) {
        readerSnapshot = { query, report, receivedAt: performance.now() };
        render();
      }
      return;
    }
    if (!reuse) {
      const report = await get("report");
      if (task !== request || task.signal.aborted) return;
      snapshot = { query, report, receivedAt: performance.now() };
      if (view === "events" && $("results").getAttribute("aria-busy") === "true") render();
    }
    if (view === "events") {
      fetchingLog = true;
      p.set("end", snapshot.report.end);
      const rows = await get("log");
      if (task !== request || task.signal.aborted) return;
      snapshot.logs = rows;
      if (view !== "events") return;
    }
    render();
  } catch (error) {
    if (fetchingLog && view !== "events") return;
    if (task === request && error.name !== "AbortError") {
      const invalid = error.message?.startsWith("Check your");
      if (!available || invalid) {
        $("results").setAttribute("aria-busy", "false");
        $("coverage").textContent = "";
        $("focus").hidden = true;
        if (view === "events") {
          $("events").hidden = false;
          html("eventtable", "");
          $("eventcount").textContent = invalid ? "Check filters" : "Events unavailable";
          $("page").textContent = "";
          $("next").disabled = $("prev").disabled = $("share").disabled = true;
          $("csv").removeAttribute("href");
          $("json").removeAttribute("href");
        } else $(view).hidden = true;
      }
      $("stamp").textContent = "Unavailable";
      notice(error.message || "Request timed out. Retrying.");
      if (error instanceof TypeError) console.error(error);
    }
  } finally {
    clearTimeout(timeout);
    if (task === request) request = null;
  }
}
setInterval(() => {
  if (!document.hidden && !paused && !request && !$("drawer").open && !$("zones").open) load();
}, refreshMs);
document.onvisibilitychange = () => {
  if (!document.hidden && !paused && !request && !$("drawer").open && !$("zones").open) load();
};

function ipButton(ip) {
  return '<button class="ip" data-ip="' + esc(ip) + '">' + esc(ip) + "</button>";
}

function userButton(name) {
  return '<button class="mono" data-user="' + esc(name) + '">' + esc(user(name)) + "</button>";
}

function badge(name) {
  return '<span class="level ' + name.toLowerCase() + '">' + name + "</span>";
}

function empty(msg) {
  return '<p class="blank">' + msg + "</p>";
}

function table(head, rows, msg = "No matching records.") {
  if (!rows.length) return empty(msg);
  return (
    '<div class="tablebox"><table><thead><tr>' +
    head.map((h) => '<th class="' + (h[1] || "") + '">' + h[0] + "</th>").join("") +
    "</tr></thead><tbody>" +
    rows
      .map(
        (r) =>
          "<tr>" +
          r
            .map(
              (val, i) =>
                '<td class="' +
                (head[i][1] || "") +
                '"' +
                (head[i][2] ? ' data-label="' + head[i][2] + '"' : "") +
                ">" +
                val +
                "</td>",
            )
            .join("") +
          "</tr>",
      )
      .join("") +
    "</tbody></table></div>"
  );
}

function overview() {
  const d = data;
  const delta = (key, val) => {
    if (!d.previous) return "";
    const diff = val - d.previous[key];
    return (diff > 0 ? "+" : "") + num(diff) + " vs previous";
  };
  const active = d.incidents.filter((i) => i.active).length;
  activityNote(d.activity);
  const stats = [
    ["Rejections", d.events, delta("events", d.events), "events"],
    ["Source IPs", d.sources.length, delta("sources", d.sources.length), "sources"],
    [
      "Incidents",
      d.incidents.length,
      active + (params.has("end") ? " active at end" : " active now"),
      "incidents",
    ],
    [
      "Bans issued",
      d.enforcement.issued,
      d.bans.filter((b) => !b.end).length + " still open",
      "bans",
    ],
  ];
  const readable = d.bans_read && d.now - d.bans_read < 40;
  html(
    "numbers",
    stats
      .map(
        ([title, value, note, action]) =>
          '<button class="stat" data-go="' +
          action +
          '"><span>' +
          title +
          "</span><b>" +
          (action === "bans" && !readable ? "—" : num(value)) +
          "</b><small>" +
          (action === "bans" && !readable ? "log unavailable" : note) +
          "</small></button>",
      )
      .join(""),
  );
  $("interval").textContent =
    duration(d.step).replace(" 0s", "").replace(" 0m", "").replace(" 0h", "") +
    " / " +
    region();
  legend();
  paintMap();
  html("short", incidentTable(d.incidents.slice(0, 5), true));
  html("targets", ranks(d.targets.slice(0, 5), "user"));
  html("sources", sourceTable(d.sources.slice(0, 5)));
  html(
    "banlist",
    d.bans
      .slice(0, 5)
      .map(
        (b) =>
          '<div class="fact">' +
          ipButton(b.ip) +
          '<span class="mono">' +
          (b.end ? duration(b.end - b.start) : "Open") +
          "</span></div>",
      )
      .join("") || empty("No bans during this interval."),
  );
  draw();
}

function ranks(items, type) {
  if (!items.length) return empty("No events in this interval.");
  return (
    '<div class="ranks">' +
    items
      .map(
        ([key, n, title]) =>
          '<button class="rank" data-' +
          type +
          '="' +
          esc(key) +
          '"><span>' +
          esc(title || user(key)) +
          '</span><span class="track"><i style="width:' +
          (100 * n) / items[0][1] +
          '%"></i></span><span>' +
          num(n) +
          "</span></button>",
      )
      .join("") +
    "</div>"
  );
}

function sourceTable(items) {
  return table(
    [
      ["Source", "source"],
      ["Network", "network"],
      ["Last seen", "mono time"],
      ["IP risk", "num", "risk"],
      ["Events", "num count", "events"],
    ],
    items.map((s) => [
      ipButton(s.ip),
      esc(s.network.code || "—") + (s.network.asn ? " · AS" + s.network.asn : ""),
      displayTime(s.last, true),
      '<button class="score" data-risk="' + esc(s.ip) + '">' + s.risk + "/100</button>",
      num(s.count),
    ]),
  );
}

function reputation(ip) {
  return (
    '<a target="_blank" rel="noopener noreferrer" href="https://www.abuseipdb.com/check/' +
    esc(ip) +
    '">AbuseIPDB<svg width="13" height="13" viewBox="0 0 14 14" stroke="currentColor" fill="none" stroke-width="1.4" aria-hidden="true"><path d="M3 11L11 3M4 3H11V10"/></svg></a><a target="_blank" rel="noopener noreferrer" href="https://www.virustotal.com/gui/ip-address/' +
    esc(ip) +
    '">VirusTotal<svg width="13" height="13" viewBox="0 0 14 14" stroke="currentColor" fill="none" stroke-width="1.4" aria-hidden="true"><path d="M3 11L11 3M4 3H11V10"/></svg></a>'
  );
}

function focusIP() {
  const s = data.sources[0];
  if (!s) return;
  $("focus").hidden = false;
  const net = s.network;
  html(
    "focus",
    '<div class="section"><h2 class="mono">' +
      esc(s.ip) +
      ' <button class="score" data-risk="' +
      esc(s.ip) +
      '">Risk ' +
      s.risk +
      '/100</button></h2><button data-clear="ip">All sources ×</button></div><p class="note">' +
      esc(
        [net.country, net.provider, net.asn ? "AS" + net.asn : ""].filter(Boolean).join(" · "),
      ) +
      '</p><p class="sub">' +
      when(s.first) +
      " – " +
      when(s.last) +
      " · " +
      num(s.count) +
      " events</p>" +
      (s.reputation
        ? "<p>AbuseIPDB score " +
          s.reputation.score +
          "/100 · " +
          s.reputation.reports +
          " reports · " +
          when(s.reputation.checked) +
          "</p>"
        : "") +
      '<div class="actions">' +
      reputation(s.ip) +
      '<button data-go="events">View log →</button></div>',
  );
}

function incidentTable(items, short = false) {
  const headings = [
    ["Source", "source"],
    ["Type", "kind"],
    ["Events", "num count", "events"],
    ["Peak/min", "num optional", "peak/min"],
    ["Risk", "num risk", "risk"],
    ["Last seen", "mono time"],
    ["", "inspect"],
  ];
  if (!short)
    headings.splice(
      2,
      0,
      ["Duration", "mono duration", "duration"],
      ["Users", "num users", "users"],
      ["Pattern", "peers"],
    );
  return table(
    headings,
    items.map((i) => {
      const row = [
        ipButton(i.ip),
        badge(i.level),
        num(i.count),
        num(i.peak),
        '<button class="score ' +
          (i.risk >= 70 ? "urgent" : "") +
          '" data-detail="' +
          data.incidents.indexOf(i) +
          '" aria-label="Inspect risk ' +
          i.risk +
          " for " +
          esc(i.ip) +
          '">' +
          i.risk +
          "/100</button>",
        displayTime(i.last, true),
        '<button class="trail-link" data-detail="' +
          data.incidents.indexOf(i) +
          '" aria-label="View timeline for ' +
          esc(i.ip) +
          '">Timeline →</button>',
      ];
      if (!short)
        row.splice(
          2,
          0,
          duration(i.last - i.first),
          num(i.users),
          i.peers.length ? i.peers.length + (i.peers.length === 1 ? " peer" : " peers") : "—",
        );
      return row;
    }),
    "No matching incidents.",
  );
}

function incidents() {
  const open = all("#patterns details").map((e) => e.open);
  html(
    "patterns",
    data.patterns.length
      ? "<h2>Matching activity</h2><p>These IPs tried the same usernames with the same attempt counts.</p>" +
          data.patterns
            .map(
              (p, i) =>
                "<details><summary>" +
                p.ips.length +
                " sources · " +
                p.sessions +
                " sessions · " +
                num(p.count) +
                ' events</summary><div class="actions evidence">' +
                p.ips.map(ipButton).join("") +
                "</div><p>Per session &nbsp; " +
                Object.entries(p.targets)
                  .map(([u, n]) => esc(user(u)) + " × " + n)
                  .join(" · ") +
                "</p></details>",
            )
            .join("")
      : "",
  );
  all("#patterns details").forEach((e, i) => (e.open = !!open[i]));
  const kind = $("kind").value,
    sort = $("sort").value;
  const rows = data.incidents
    .filter((i) => !kind || i.level === kind || (kind === "Matched" && i.peers.length))
    .sort((a, b) => b[sort] - a[sort]);
  $("incidentcount").textContent =
    num(rows.length) + (rows.length === 1 ? " incident" : " incidents");
  html("incidenttable", incidentTable(rows));
}
$("sort").onchange = $("kind").onchange = incidents;

function events(p) {
  const page = +(params.get("page") || 1);
  $("share").disabled = false;
  $("eventcount").textContent = num(logs.total) + " events";
  $("csv").href = "/api/export/csv?" + p;
  $("json").href = "/api/export/json?" + p;
  $("prev").disabled = page <= 1;
  $("next").disabled = page * 25 >= logs.total;
  $("page").textContent =
    page + " / " + Math.max(1, Math.ceil(logs.total / 25)) + (page > 1 ? " · fixed time" : "");
  html(
    "eventtable",
    table(
      [
        ["Time · " + esc(offset(data.end)), "mono time"],
        ["Source IP", "source"],
        ["Country", "country"],
        ["Network", "network"],
        ["Username", "user", "user"],
        ["Outcome", "outcome"],
        ["Severity", "kind"],
      ],
      logs.rows.map((e) => [
        displayTime(Date.parse(e.utc) / 1000),
        ipButton(e.ip),
        '<button data-country="' + esc(e.code || "ZZ") + '">' + esc(e.country) + "</button>",
        e.asn
          ? '<button data-asn="' +
            e.asn +
            '">AS' +
            e.asn +
            "</button><small>" +
            esc(e.provider) +
            "</small>"
          : "Unknown",
        userButton(e.username),
        outcomes[e.outcome],
        badge(e.severity[0].toUpperCase() + e.severity.slice(1)),
      ]),
    ),
  );
}

function drawer(title, body) {
  if ($("results").getAttribute("aria-busy") !== "true") request?.abort();
  $("detailtitle").textContent = title;
  $("detail").innerHTML = body;
  $("drawer").showModal();
  $("drawer").scrollTop = 0;
}

$("close").onclick = () => $("drawer").close();
$("drawer").onclick = (e) => {
  if (e.target === $("drawer") && e.clientX < $("drawer").getBoundingClientRect().left)
    $("drawer").close();
};
$("allcountries").onclick = () =>
  drawer(
    "Source countries",
    ranks(
      data.countries.map(([code, name, n]) => [code, n, name]),
      "country",
    ),
  );
$("allusers").onclick = () => drawer("Targeted users", ranks(data.targets, "user"));
$("allsources").onclick = () =>
  drawer(
    "Source IPs",
    ranks(
      data.sources.map((s) => [s.ip, s.count]),
      "ip",
    ),
  );
document.addEventListener("click", (e) => {
  const el = e.target.closest("button,nav a");
  if (!el || el.disabled) return;
  const d = el.dataset;
  if (d.view) {
    if (e.ctrlKey || e.metaKey) return;
    e.preventDefault();
    switchView(d.view);
  }
  if (d.period)
    go({
      period: d.period,
      start: null,
      end: null,
    });
  if (d.go === "sources") $("allsources").click();
  else if (d.go) switchView(d.go);
  if (d.clear) {
    const updates = {};
    if (["all", "start"].includes(d.clear)) {
      updates.start = null;
      updates.end = null;
    }
    if (d.clear === "all") filterKeys.forEach((k) => (updates[k] = null));
    else updates[d.clear] = null;
    go(updates);
  }
  if (d.ip)
    go({
      ip: d.ip,
      view: "overview",
      username: null,
      asn: null,
      country: null,
      q: null,
      severity: null,
      outcome: null,
    });
  if (d.user)
    go({
      username: d.user,
      view: "events",
    });
  if (d.country)
    go({
      country: d.country,
      view: "events",
      ip: null,
    });
  if (d.asn)
    go({
      asn: d.asn,
      view: "events",
      ip: null,
    });
  if (d.risk) {
    const info = data.sources.find((s) => s.ip === d.risk);
    drawer(
      "IP risk · " + info.risk + " / 100",
      "<h3>" +
        ipButton(info.ip) +
        "</h3><p>" +
        num(info.count) +
        " events in this selection. Score uses the full filtered history for this address.</p>" +
        Object.entries(info.parts)
          .map(([k, n]) => '<div class="fact">' + k + "<b>+" + n + "</b></div>")
          .join("") +
        '<p><a class="textlink" href="/docs">Scoring rules</a></p>',
    );
  }
  if (d.detail) inspect(+d.detail);
  if (d.hour) openHour(+d.hour);
  if (d.window) openHour(+d.window, +d.stop, d.source);
  if (d.session) {
    const item = data.incidents[d.session];
    go({
      ip: item.ip,
      start: item.first,
      end: item.last,
      period: null,
      view: "events",
    });
  }
  if (d.level) {
    const k = +d.level;
    if (visible[k] && visible.filter(Boolean).length === 1) return;
    visible[k] = !visible[k];
    legend();
    draw();
  }
});

function legend() {
  const n = [data.events - data.high - data.critical, data.high, data.critical];
  html(
    "legend",
    levels
      .map(
        (s, i) =>
          '<button data-level="' +
          i +
          '" aria-pressed="' +
          visible[i] +
          '"><i class="swatch" style="--color:var(' +
          paint[i] +
          ')"></i>' +
          s +
          " <b>" +
          num(n[i]) +
          "</b></button>",
      )
      .join(""),
  );
}
const canvas = $("timeline");

function selected(i) {
  selection = i;
  draw();
}

function draw() {
  if (!data || view !== "overview" || !canvas.clientWidth) return;
  const style = getComputedStyle(doc),
    color = (key) => style.getPropertyValue(key);
  const series = data.timeline,
    w = canvas.clientWidth,
    h = canvas.clientHeight,
    ratio = devicePixelRatio || 1;
  canvas.width = w * ratio;
  canvas.height = h * ratio;
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  const max = Math.max(
    1,
    ...series.map((d) => d.reduce((s, n, j) => s + (visible[j] ? n : 0), 0)),
  );
  const scale = Math.pow(10, Math.floor(Math.log10(max / 4)));
  const unit = Math.max(
    1,
    Math.ceil([1, 2, 2.5, 5, 10].map((n) => n * scale).find((v) => v >= max / 4)),
  );
  const left = max > 999 ? 42 : 31,
    bottom = h - 25,
    stride = (w - left - 3) / series.length;
  geometry = {
    left,
    stride,
  };
  ctx.font = "11px Code,monospace";
  ctx.textAlign = "right";
  for (let i = 0; i <= 4; i++) {
    const y = Math.round(bottom - ((bottom - 10) * i) / 4);
    ctx.fillStyle = color("--mute");
    ctx.fillText(num(unit * i), left - 7, y + 4);
    ctx.fillStyle = color("--grid");
    ctx.fillRect(left, y, w - left, 1);
  }
  series.forEach((d, i) => {
    const x = left + i * stride;
    if (i === selection) {
      ctx.fillStyle = color("--grid");
      ctx.fillRect(x, 4, stride, bottom - 4);
    }
    if (data.origin + (i + 1) * data.step <= data.coverage) {
      ctx.fillStyle = color("--rule");
      ctx.fillRect(x, bottom - 2, stride, 2);
      return;
    }
    let y = bottom;
    d.forEach((n, k) => {
      if (!n || !visible[k]) return;
      const height = Math.max(0.8, (n * (bottom - 10)) / (4 * unit));
      ctx.fillStyle = color(paint[k]);
      ctx.fillRect(x + stride * 0.11, y - height, stride * 0.78, height);
      y -= height;
    });
  });
  const ticks = Math.max(3, Math.min(8, Math.floor((w - left) / 79)));
  ctx.fillStyle = color("--mute");
  for (let i = 0; i <= ticks; i++) {
    const time = Math.min(
      data.end,
      Math.max(data.start, data.origin + Math.floor((series.length * data.step * i) / ticks)),
    );
    ctx.textAlign = i === 0 ? "left" : i === ticks ? "right" : "center";
    ctx.fillText(
      data.step >= 3600 ? wall(time).slice(5, 10) : clock(time).slice(0, 5),
      left + ((w - left - 3) * i) / ticks,
      h - 5,
    );
  }
  const tip = $("tip");
  tip.hidden = !series[selection];
  if (!tip.hidden) {
    const t = data.origin + selection * data.step;
    const label =
      stamp(Math.max(t, data.start)).slice(0, -3) + " " + offset(Math.max(t, data.start));
    tip.textContent =
      label +
      "\n" +
      (t + data.step <= data.coverage
        ? "No coverage"
        : levels.map((v, j) => v.padEnd(11) + num(series[selection][j])).join("\n"));
    const x = left + (selection + 0.5) * stride;
    tip.style.left =
      Math.max(0, x + tip.offsetWidth + 12 > w ? x - tip.offsetWidth - 10 : x + 10) + "px";
  }
}

function pick(e) {
  if (geometry)
    selected(
      Math.min(
        data.timeline.length - 1,
        Math.max(0, Math.floor((e.offsetX - geometry.left) / geometry.stride)),
      ),
    );
}

function openBucket() {
  if (selection < 0) return;
  const t = data.origin + selection * data.step;
  if (t + data.step <= data.coverage) return;
  go({
    view: "events",
    start: Math.max(t, data.start),
    end: Math.min(data.end, t + data.step - 1),
    period: null,
  });
}
canvas.onpointermove = pick;
canvas.onclick = (e) => {
  pick(e);
  openBucket();
};
canvas.onpointerleave = canvas.onblur = () => selected(-1);
canvas.onkeydown = (e) => {
  if (!data) return;
  if (e.key === "Enter") openBucket();
  if (e.key === "Escape") selected(-1);
  if (e.key.startsWith("Arrow")) {
    e.preventDefault();
    const n = data.timeline.length;
    selected(selection < 0 ? 0 : (selection + (e.key === "ArrowLeft" ? -1 : 1) + n) % n);
  }
};
new ResizeObserver(draw).observe(canvas);
document.fonts.ready.then(draw);
let paths = [];
fetch("/console/world.json")
  .then((r) => r.json())
  .then((obj) => {
    for (const [code, path] of Object.entries(obj)) {
      const el = document.createElementNS("http://www.w3.org/2000/svg", "path");
      el.setAttribute("d", path);
      $("world").append(el);
      paths.push([code, el]);
    }
    paintMap();
  })
  .catch(() => {
    $("world").hidden = true;
  });

function readout() {
  $("mapreadout").innerHTML =
    data.countries
      .slice(0, 3)
      .map(
        ([c, country, n]) =>
          '<button data-country="' +
          esc(c) +
          '" title="' +
          esc(country) +
          '">' +
          esc(c) +
          " <b>" +
          num(n) +
          "</b></button>",
      )
      .join("") || "No source locations";
}

function paintMap() {
  if (!data || view !== "overview") return;
  const places = new Map(data.countries.map((x) => [x[0], x]));
  $("allcountries").textContent = "All " + places.size + " →";
  readout();
  for (const [code, el] of paths) {
    const place = places.get(code);
    if (place) {
      el.dataset.country = code;
      el.style.opacity = 0.24 + 0.76 * Math.sqrt(place[2] / data.countries[0][2]);
      el.onpointerenter = () =>
        ($("mapreadout").textContent = place[1] + " · " + num(place[2]) + " events");
      el.onpointerleave = readout;
      el.onclick = () =>
        go({
          country: code,
          view: "events",
          ip: null,
        });
    } else {
      delete el.dataset.country;
      el.style.opacity = "";
      el.onpointerenter = el.onpointerleave = el.onclick = null;
    }
  }
}
$("openonly").onchange = bans;
$("drawer").onclose = () => {
  if ($("drawer").open) return;
  trailRequest?.abort();
  if (params.has("incident")) {
    history.replaceState(null, "", url({ incident: null }));
    params.delete("incident");
  }
};
route();
