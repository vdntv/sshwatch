"use strict";

function measures(id, values) {
  html(
    id,
    values
      .map(
        ([label, value, note]) =>
          '<div class="stat"><span>' +
          esc(label) +
          "</span><b>" +
          esc(value) +
          "</b><small>" +
          esc(note) +
          "</small></div>",
      )
      .join(""),
  );
}

function openHour(start, end = start + 3599, ip = null) {
  // Hourly counts and ban matches use all users and outcomes for the source.
  const clear = Object.fromEntries(filterKeys.map((key) => [key, null]));
  go({ ...clear, view: "events", start, end, ip, period: null });
}

function hourRange(hour) {
  const end = hour + 3600;
  const left =
    clock(hour).slice(0, 5) + (offset(hour) === offset(end) ? "" : " " + offset(hour));
  return left + "–" + clock(end).slice(0, 5) + " " + offset(end);
}

function activityNote(sample) {
  $("activity").hidden = !sample;
  if (!sample) return;
  const { count, threshold, unusual, hour, samples } = sample;
  const link =
    '<button data-hour="' + hour + '" class="textlink">' + hourRange(hour) + "</button>";
  const basis =
    threshold === null
      ? samples + " of 72 hours for comparison"
      : "threshold " + num(threshold);
  const message =
    count === null
      ? "Incomplete coverage"
      : (unusual ? "<strong>Unusual volume</strong> · " : "") +
        num(count) +
        (count === 1 ? " rejection" : " rejections") +
        " · " +
        basis;
  html(
    "activity",
    "<span>Last full hour &nbsp; " +
      link +
      "</span><span>" +
      message +
      '</span><button class="textlink" data-go="pipeline">Hourly history →</button>',
  );
}

function minuteHistory(status) {
  const { minutes, monitoring_since: since } = status;
  let known = 0,
    missed = 0;
  const cells = minutes.map(({ minute, polls, ingested }) => {
    const measured = since && minute >= since;
    const state = polls ? "ok" : measured ? "missed" : "unknown";
    if (polls) known++;
    else if (measured) missed++;
    const label = polls
      ? num(polls) + " check-ins · " + num(ingested) + " records"
      : measured
        ? "No check-in"
        : "Before monitoring";
    return '<i class="' + state + '" title="' + when(minute) + " · " + label + '"></i>';
  });
  html("heartbeats", cells.join(""));
  $("firstMinute").textContent = clock(minutes[0].minute).slice(0, 5);
  $("lastMinute").textContent =
    clock(minutes.at(-1).minute).slice(0, 5) + " " + offset(minutes.at(-1).minute);
  $("pulseNote").textContent =
    "Minutes with a check-in · " +
    known +
    " of 60" +
    (missed ? ", " + missed + " without one" : "") +
    (known + missed < minutes.length ? ". Hatched minutes predate monitoring." : ".");
}

function hourSummary(sample) {
  const { count, hour, threshold, unusual } = sample;
  return (
    stamp(hour).slice(0, 5) +
    " · " +
    hourRange(hour) +
    " · " +
    (count === null
      ? "Incomplete coverage"
      : num(count) + (count === 1 ? " rejection" : " rejections")) +
    (threshold === null ? "" : " · threshold " + num(threshold)) +
    (unusual ? " · Unusual volume" : "")
  );
}

function hourHistory(history) {
  const max = Math.max(1, ...history.flatMap(({ count, threshold }) => [count, threshold]));
  const columns = history.map((sample, index) => {
    const { hour, count, threshold, unusual } = sample;
    const state = count === null ? "unknown" : unusual ? "unusual" : "";
    const bar = count === null ? "" : '<i style="height:' + (100 * count) / max + '%"></i>';
    const rule =
      threshold === null ? "" : '<b style="bottom:' + (100 * threshold) / max + '%"></b>';
    return (
      '<button class="' +
      state +
      '" data-hour="' +
      hour +
      '" data-index="' +
      index +
      '" aria-label="' +
      esc(hourSummary(sample)) +
      '">' +
      bar +
      rule +
      "</button>"
    );
  });
  html("hours", columns.join(""));
  const tick = (s) => "<span>" + clock(s.hour).slice(0, 5) + "</span>";
  html("hourAxis", [0, 6, 12, 18, 23].map((i) => tick(history[i])).join(""));
  $("hourZone").textContent = region();
  const detail = (s) => ($("hourDetail").textContent = hourSummary(s));
  detail(history.at(-1));
  $("hours").onpointerover = $("hours").onfocusin = (e) => {
    const cell = e.target.closest("button");
    if (cell) detail(history[+cell.dataset.index]);
  };
  $("hours").onpointerleave = $("hours").onfocusout = () => detail(history.at(-1));
  const last = history.at(-1);
  $("basis").textContent =
    last.threshold === null
      ? "The comparison needs 72 complete hours. " + last.samples + " are available."
      : "The line marks twice the 95th percentile of the previous week’s hourly counts, with a minimum of ten. " +
        "The latest comparison uses " +
        last.samples +
        " hours.";
}

function readerHistory(s) {
  const row = (label, value) =>
    '<div class="history-row"><span>' +
    label +
    '</span><span class="mono">' +
    value +
    "</span></div>";
  const time = (t) => (t ? when(t) : "—");
  const gaps = s.gaps.map(({ last, resumed }) =>
    row(time(last) + " → " + time(resumed), duration(resumed - last)),
  );
  if (!s.live && s.heartbeat)
    gaps.unshift(row(time(s.heartbeat), s.catching_up ? "Replaying" : "Waiting"));
  html(
    "history",
    row("Monitoring since", time(s.monitoring_since)) +
      row("Last check-in", time(s.heartbeat)) +
      row("Fail2Ban log read", time(s.jail_read)) +
      row("Last insert", time(s.ingested_at)) +
      "<h3>Reader gaps</h3>" +
      (gaps.join("") || '<p class="note">No recorded gaps.</p>') +
      '<p class="note">The reader checks in about every 10 seconds. A gap of ' +
      s.stale_after +
      " seconds marks it stale. Replay can recover entries still in the journal.</p>",
  );
}

function renderPipeline(s) {
  $("results").setAttribute("aria-busy", "false");
  $("pipeline").hidden = false;
  $("focus").hidden = true;
  $("coverage").textContent = "";
  refreshStamp(s.now);
  notice(
    s.live
      ? ""
      : s.catching_up
        ? "Replaying the journal."
        : "The journal reader has stopped checking in.",
  );
  $("readState").textContent = s.catching_up ? "Catching up" : s.live ? "Reading" : "Stale";
  const age = s.heartbeat === null ? null : s.now - s.heartbeat;
  const bytes = (s.database_bytes / 1048576).toLocaleString("en-US", {
    maximumFractionDigits: 2,
  });
  measures("measures", [
    ["Last check-in", age === null || age < 0 ? "—" : duration(age), "Reader heartbeat"],
    ["Insert delay", s.delay === null ? "—" : duration(s.delay), "Last journal entry saved"],
    [
      "Records written",
      s.ingested_5m === null ? "—" : num(s.ingested_5m),
      "Last 5 full minutes",
    ],
    ["Database", bytes + " MiB", "SQLite · excluding WAL"],
  ]);
  minuteHistory(s);
  hourHistory(s.activity);
  readerHistory(s);
}
