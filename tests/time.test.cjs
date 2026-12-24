const test = require("node:test");
const assert = require("node:assert/strict");
const timeZone = require("../console/time.js");

const epoch = (t) => Date.parse(t + "Z") / 1000;

test("UTC midnight and local date rollover", () => {
  const midnight = epoch("2026-12-24T00:00:00");
  assert.equal(timeZone("UTC").wall(midnight), "2026-12-24T00:00:00");
  assert.equal(timeZone("UTC").suffix(midnight), "UTC");
  assert.equal(timeZone("America/Chicago").wall(midnight), "2026-12-23T18:00:00");
  assert.equal(timeZone("local").name, Intl.DateTimeFormat().resolvedOptions().timeZone);
});

test("half and quarter hour offsets apply to the filter and display", () => {
  const t = epoch("2026-01-31T19:00");
  const india = timeZone("Asia/Kolkata");
  assert.equal(india.suffix(t), "+05:30");
  assert.deepEqual(india.instants("2026-02-01T00:30"), [t]);
  assert.equal(timeZone("Asia/Kathmandu").suffix(t), "+05:45");
  assert.equal(timeZone("America/St_Johns").suffix(t), "−03:30");
});

test("a missing minute is rejected and both occurrences of a repeated minute are available", () => {
  const ny = timeZone("America/New_York");
  assert.deepEqual(ny.instants("2026-03-08T02:30"), []);
  const repeated = ny.instants("2026-11-01T01:30");
  assert.deepEqual(repeated, [epoch("2026-11-01T05:30"), epoch("2026-11-01T06:30")]);
  assert.deepEqual(repeated.map(ny.suffix), ["−04:00", "−05:00"]);
  assert.deepEqual(timeZone("Australia/Lord_Howe").instants("2026-10-04T02:15"), []);
});

test("unknown zones and invalid dates", () => {
  assert.throws(() => timeZone("Not/A_Zone"), RangeError);
  assert.throws(() => timeZone(""), RangeError);
  assert.deepEqual(timeZone("UTC").instants("2026-02-31T12:00"), []);
  assert.deepEqual(timeZone("UTC").instants(""), []);
});
