"use strict";

// A link pins both the report and the session. Looking up a source alone
// would let a later burst silently change the evidence behind a shared link.
const identity = (row) => [row.ip, row.first, row.last].join("~");
let trailRequest;

function inspect(i) {
  const item = data.incidents[i];
  const context = { start: data.start, end: data.end, period: null, page: null };
  const link = { ...context, view: "incidents", incident: identity(item) };
  const reason =
    item.level === "Slow"
      ? "Ten or more rejections spanned at least an hour within one day. The timeline groups this IP’s low-frequency attempts outside bursts."
      : "A gap longer than " +
        duration(data.window).replace(" 0s", "") +
        " starts a new incident.";

  drawer(
    "Incident details",
    '<h3 class="source">' +
      ipButton(item.ip) +
      '</h3><p class="mono">' +
      stamp(item.first) +
      (offset(item.first) !== offset(item.last) ? " " + offset(item.first) : "") +
      " – " +
      when(item.last) +
      "</p>" +
      badge(item.level) +
      " · " +
      num(item.count) +
      " events · " +
      num(item.peak) +
      " peak/min" +
      '<div class="actions"><button id="copyIncident">Copy incident link</button>' +
      '<button data-session="' +
      i +
      '">Events in interval →</button></div>' +
      '<h3>Timeline</h3><div id="incidentTrail"><ol id="milestones"></ol><p id="trailStatus" role="status">Loading records…</p>' +
      '<details hidden><summary></summary><ol id="records"></ol><p id="pageStatus" role="status"></p></details></div>' +
      '<p class="trail-note">' +
      reason +
      " Jail actions refer to the same IP.</p>" +
      "<h3>Risk " +
      item.risk +
      " / 100</h3>" +
      Object.entries(item.parts)
        .map(
          ([name, value]) => '<div class="fact">' + esc(name) + "<b>+" + value + "</b></div>",
        )
        .join("") +
      '<p><a class="textlink" href="/docs#risk">Scoring rules</a></p><h3>Top usernames</h3>' +
      ranks(
        Object.entries(item.targets).sort((a, b) => b[1] - a[1]),
        "user",
      ) +
      (item.peers.length
        ? '<h3>Matching sources</h3><div class="actions">' +
          item.peers.map(ipButton).join("") +
          "</div>"
        : "") +
      '<div class="actions">' +
      reputation(item.ip) +
      "</div>",
  );

  $("copyIncident").onclick = (e) => copyLink(e.currentTarget, link);
  const query = new URLSearchParams(snapshot.query);
  for (const [key, value] of Object.entries({
    ...context,
    source: item.ip,
    first: item.first,
    last: item.last,
  }))
    if (value === null) query.delete(key);
    else query.set(key, value);
  readTrail(query, 0);
}

function trailRow(entry) {
  const actions = {
    first: "First rejection",
    high: "High",
    critical: "Critical",
    last: "Last rejection",
    ban: "Fail2Ban · Ban issued",
    release: "Fail2Ban · Ban lifted",
    restore: "Fail2Ban · Ban restored",
  };
  const type = entry.action;
  let label = type === "rejection" ? esc(outcomes[entry.outcome]) : actions[type];
  if (entry.username) label += " · " + userButton(entry.username);
  if (entry.count) label += " · " + num(entry.count) + " rejections";
  const cls = ["ban", "restore", "release"].includes(type) ? "jail" : type;
  return '<li class="' + cls + '">' + displayTime(entry.ts) + "<span>" + label + "</span></li>";
}

async function readTrail(query, cursor) {
  const trail = $("incidentTrail");
  const list = $("records");
  const status = $("trailStatus");
  const note = cursor ? $("pageStatus") : status;
  const more = document.createElement("button");
  more.className = "textlink";
  trailRequest?.abort();
  const task = (trailRequest = new AbortController());
  const timeout = setTimeout(() => task.abort("timeout"), 12000);
  query.set("offset", cursor);
  try {
    const response = await fetch("/api/incident?" + query, {
      signal: task.signal,
      cache: "no-store",
    });
    if (response.status === 404) {
      note.textContent = "This incident is no longer in the retained history.";
      return;
    }
    if (!response.ok) throw Error("Timeline unavailable");
    const page = await response.json();
    if (!trail.isConnected || task !== trailRequest) return;
    if (!cursor) {
      $("milestones").innerHTML = page.milestones.map(trailRow).join("");
      status.hidden = !page.remaining_actions;
      status.textContent = page.remaining_actions
        ? num(page.remaining_actions) + " more jail actions in the record list."
        : "";
      trail.querySelector("summary").textContent =
        "All " + num(page.total) + " records · " + region();
      trail.querySelector("details").hidden = false;
    }
    list.insertAdjacentHTML("beforeend", page.entries.map(trailRow).join(""));
    const end = cursor + page.entries.length;
    $("pageStatus").textContent = num(end) + " of " + num(page.total) + " records";
    if (end >= page.total) return;
    more.textContent = "Next " + Math.min(50, page.total - end) + " ↓";
    cursor = end;
  } catch {
    if (!trail.isConnected || task !== trailRequest) return;
    note.textContent = "Could not load this part of the timeline.";
    more.textContent = "Try again";
  } finally {
    clearTimeout(timeout);
  }
  more.onclick = () => {
    more.remove();
    (cursor ? $("pageStatus") : note).textContent = "Loading…";
    readTrail(query, cursor);
  };
  (cursor ? $("pageStatus") : note).append(" · ", more);
}

function bans() {
  const rows = data.bans.filter((b) => !$("openonly").checked || !b.end);
  const jail = data.enforcement;
  const readable = data.bans_read && data.now - data.bans_read < 40;
  const haveRecords = readable || data.bans.length > 0;
  const delay = jail.median_seconds;
  measures("enforcement", [
    ["Bans issued", haveRecords ? num(jail.issued) : "—", "Excludes restorations"],
    ["Repeat IPs", haveRecords ? num(jail.repeat_ips) : "—", "Banned at least twice"],
    ["Time to ban", delay === null ? "—" : duration(delay), "Median from first rejection"],
    [
      "Rejections per ban",
      jail.median_attempts === null ? "—" : num(jail.median_attempts),
      "Median before the ban",
    ],
  ]);
  $("banbasis").textContent =
    (haveRecords
      ? num(jail.matched) +
        " of " +
        num(jail.issued) +
        " new bans matched a rejection from the same IP in the preceding " +
        duration(data.window).replace(" 0s", "") +
        ". "
      : "") + "Medians use matched bans only.";
  $("bancount").textContent =
    "SSH jail · " + num(rows.length) + (rows.length === 1 ? " record" : " records");
  $("banstatus").textContent =
    (readable
      ? "Log read " + clock(data.bans_read) + " " + offset(data.bans_read) + ". "
      : "Fail2Ban log unavailable. ") +
    (data.bans_since ? "First recorded action " + when(data.bans_since) + ". " : "") +
    "Open means no release was recorded by the end of this range.";
  html(
    "bantable",
    table(
      [
        ["Source", "source"],
        ["Country", "country"],
        ["Started · " + offset(data.end), "mono started", "start"],
        ["Ended", "mono ended", "end"],
        ["Duration", "mono duration", "duration"],
        ["Rejections", "num count", "rejections"],
        ["To ban", "mono delay", "to ban"],
        ["State", "kind"],
      ],
      rows.map((b) => [
        ipButton(b.ip),
        esc(b.network.country),
        displayTime(b.start),
        b.end ? displayTime(b.end) : "—",
        duration((b.end || data.end) - b.start),
        b.attempts ?? "—",
        b.first === null
          ? "—"
          : '<button class="trail-link" data-window="' +
            b.first +
            '" data-stop="' +
            b.start +
            '" data-source="' +
            esc(b.ip) +
            '" title="Rejections before this ban">' +
            duration(b.start - b.first) +
            "</button>",
        (b.restored ? "Restored · " : "") + (b.end ? "Released" : "Open"),
      ]),
      readable || rows.length ? "No bans in this selection." : "No jail history available.",
    ),
  );
}
