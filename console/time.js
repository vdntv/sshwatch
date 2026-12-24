"use strict";

// The API and share links use epoch seconds. Only the display and the two
// wall-clock inputs depend on this choice.
function timeZone(choice) {
  const name = choice === "local" ? Intl.DateTimeFormat().resolvedOptions().timeZone : choice;
  if (!name || !/^[A-Za-z][A-Za-z0-9+_/-]*$/.test(name)) throw RangeError("Unknown time zone");
  const formatter = new Intl.DateTimeFormat("en-CA", {
    timeZone: name,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });

  function wall(seconds) {
    if (name === "UTC") return new Date(seconds * 1000).toISOString().slice(0, 19);
    const parts = {};
    for (const part of formatter.formatToParts(seconds * 1000)) parts[part.type] = part.value;
    return (
      parts.year +
      "-" +
      parts.month +
      "-" +
      parts.day +
      "T" +
      parts.hour +
      ":" +
      parts.minute +
      ":" +
      parts.second
    );
  }

  function offset(seconds) {
    if (name === "UTC") return 0;
    return Date.parse(wall(seconds) + "Z") / 1000 - Math.floor(seconds);
  }

  function suffix(seconds) {
    const minutes = offset(seconds) / 60;
    if (!minutes) return "UTC";
    const absolute = Math.abs(minutes);
    const pad = (n) => String(n).padStart(2, "0");
    return (
      (minutes < 0 ? "−" : "+") + pad(Math.floor(absolute / 60)) + ":" + pad(absolute % 60)
    );
  }

  function instants(input) {
    // Both offsets around a daylight-saving transition are candidates. A
    // spring gap has no round trip. A repeated fall minute has two.
    const utc = Date.parse(input + "Z") / 1000;
    if (!Number.isFinite(utc)) return [];
    const offsets = new Set([-36, 0, 36].map((h) => offset(utc + h * 3600)));
    return Array.from(offsets, (n) => utc - n)
      .filter((t) => wall(t).slice(0, 16) === input)
      .sort((a, b) => a - b);
  }
  return { choice, name, wall, suffix, instants };
}

if (typeof module !== "undefined") module.exports = timeZone;

function initClock() {
  let zone;
  try {
    zone = timeZone(localStorage.getItem("sshwatch-zone") || "UTC");
  } catch {
    zone = timeZone("UTC");
  }
  const picker = $("zones");
  const field = $("zoneSearch");
  const local = timeZone("local").name;
  const names = new Set(Intl.supportedValuesOf?.("timeZone") || []);
  // Older ICU lists expose the historic spellings, while accepting both.
  for (const [alias, modern] of [
    ["Asia/Calcutta", "Asia/Kolkata"],
    ["Europe/Kiev", "Europe/Kyiv"],
    ["Asia/Katmandu", "Asia/Kathmandu"],
  ]) {
    if (names.has(alias)) {
      try {
        timeZone(modern);
        names.delete(alias);
        names.add(modern);
      } catch {}
    }
  }
  const zones = [...names].sort();

  function apply(value) {
    try {
      zone = timeZone(value);
    } catch {
      $("zoneError").textContent =
        "Unknown time zone. Enter a city or a full name such as Asia/Kolkata.";
      return;
    }
    try {
      localStorage.setItem("sshwatch-zone", value);
    } catch {}
    picker.close();
    labels();
    route();
  }

  function labels() {
    for (const label of all(".zone-name")) label.textContent = zone.name;
    $("zone").title = "Change time zone · " + zone.name;
    $("zone").setAttribute("aria-label", $("zone").title);
    for (const el of all("[data-zone]"))
      el.ariaPressed = String(zone.choice === el.dataset.zone);
  }

  function suggestions() {
    const needle = field.value.trim().replaceAll(" ", "_").toLowerCase();
    const results = needle
      ? zones.filter((z) => z.toLowerCase().includes(needle)).slice(0, 12)
      : [];
    $("zoneError").textContent = "";
    html(
      "matches",
      results
        .map(
          (name) =>
            '<button type="button" data-choice="' +
            esc(name) +
            '">' +
            esc(name) +
            "<span>" +
            timeZone(name).suffix(Date.now() / 1000) +
            "</span></button>",
        )
        .join(""),
    );
  }

  $("localName").textContent = local;
  $("zone").onclick = () => {
    field.value = ["local", "UTC"].includes(zone.choice) ? "" : zone.choice;
    suggestions();
    picker.showModal();
  };
  $("closeZone").onclick = () => picker.close();
  picker.onclick = (event) => {
    const target = event.target.closest("[data-zone], [data-choice]");
    if (target) apply(target.dataset.zone || target.dataset.choice);
    if (event.target === picker) {
      const bounds = picker.getBoundingClientRect();
      if (
        event.clientX < bounds.left ||
        event.clientX > bounds.right ||
        event.clientY < bounds.top ||
        event.clientY > bounds.bottom
      )
        picker.close();
    }
  };
  field.oninput = suggestions;
  $("zoneForm").onsubmit = (event) => {
    event.preventDefault();
    const choice = field.value.trim().replaceAll(" ", "_");
    const matches = all("[data-choice]");
    apply(!choice.includes("/") && matches.length === 1 ? matches[0].dataset.choice : choice);
  };
  labels();
  return () => zone;
}
