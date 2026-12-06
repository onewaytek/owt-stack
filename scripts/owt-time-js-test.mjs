// node scripts/owt-time-js-test.mjs: js/owt-time.js renders in the viewer's zone (TZ sets it).
import { createRequire } from "node:module";
import assert from "node:assert/strict";
const require = createRequire(import.meta.url);
const { render } = require("../js/owt-time.js");

function el(datetime, kind) {
    return { getAttribute: (n) => (n === "datetime" ? datetime : kind) };
}

const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
assert.equal(tz, "America/Chicago", "run with TZ=America/Chicago");
assert.equal(render(el("2027-03-14T20:05:00.000000Z", "minute")), "2027-03-14 3:05 PM CDT");
assert.equal(render(el("2027-01-15T03:30:00.000000Z", "minute")), "2027-01-14 9:30 PM CST");
assert.equal(render(el("2027-01-15T03:30:00.000000Z", "date")), "2027-01-14");
assert.equal(render(el("2027-01-15T18:00:00.000000Z", "minute")), "2027-01-15 12:00 PM CST");
assert.equal(render(el("2027-01-15T06:00:00.000000Z", "minute")), "2027-01-15 12:00 AM CST");
assert.equal(render(el("not a time", "minute")), null);
console.log("owt-time.js: ok");
