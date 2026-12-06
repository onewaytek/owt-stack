// owt-time.js: shows each `<time data-owt-local>` element in the viewer's own zone.
//
// owt_web::text::time_tag renders `<time datetime="<RFC 3339 UTC>" data-owt-local="minute|date">`
// with its text in a zone the server chose, labelled. This script rewrites that text into
// the browser's zone in the same shape (`2027-03-14 3:05 PM CDT`, or `2027-03-14`), and
// keeps the server's rendering as the element's `title`. It runs on load and on every htmx
// swap. Without it (or without JavaScript) the server's labelled rendering stays.
//
// For consumer apps, where the viewer's zone is the right one (the README's "Time and
// dates"). Pages whose times follow an owner's zone (a practice, a location) do not load it.
// Served as a static file; no dependencies.
(function () {
    "use strict";

    function pad(n) {
        return (n < 10 ? "0" : "") + n;
    }

    // The parts of `instant` in the viewer's zone, from Intl.
    function parts(instant) {
        var out = {};
        new Intl.DateTimeFormat("en-US", {
            year: "numeric",
            month: "2-digit",
            day: "2-digit",
            hour: "numeric",
            minute: "2-digit",
            hour12: true,
            timeZoneName: "short",
        })
            .formatToParts(instant)
            .forEach(function (p) {
                out[p.type] = p.value;
            });
        return out;
    }

    // `el`'s text in the viewer's zone, or null when its `datetime` does not parse.
    function render(el) {
        var instant = new Date(el.getAttribute("datetime"));
        if (isNaN(instant.getTime())) return null;
        var p = parts(instant);
        var date = p.year + "-" + p.month + "-" + p.day;
        if (el.getAttribute("data-owt-local") === "date") return date;
        return date + " " + Number(p.hour) + ":" + p.minute + " " +
            (p.dayPeriod || "").toUpperCase() + " " + p.timeZoneName;
    }

    function localize(root) {
        var scope = root && root.querySelectorAll ? root : document;
        var els = scope.querySelectorAll("time[data-owt-local]");
        for (var i = 0; i < els.length; i++) {
            var el = els[i];
            if (el.hasAttribute("data-owt-localized")) continue;
            var text = render(el);
            if (text === null) continue;
            if (!el.hasAttribute("title")) el.setAttribute("title", el.textContent);
            el.textContent = text;
            el.setAttribute("data-owt-localized", "");
        }
    }

    if (typeof module === "object" && module.exports) {
        module.exports = { render: render, localize: localize };
    }
    if (typeof document === "undefined") return;
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () {
            localize(document);
        });
    } else {
        localize(document);
    }
    document.addEventListener("htmx:load", function (e) {
        localize(e.target);
    });
})();
