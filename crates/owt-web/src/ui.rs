//! Page components every app renders the same way: alerts, a form's errors, a form
//! field, pagination, an error page's body.
//!
//! Each is an Askama template compiled into this crate, so an app's page embeds one
//! as a value: `{{ alerts }}`, with no file to copy. The markup carries only `owt-*`
//! classes, defined in `tailwind/owt.css` over semantic tokens (`--color-owt-ink`,
//! `--color-owt-accent`, `--color-owt-danger`…) that an app's own `@theme` sets, so
//! the components take the app's look without the app writing their CSS. An app's
//! stylesheet does not scan this crate, which is why the markup names no utility.
//!
//! Text in them is escaped as in any template; a password field never echoes its
//! value.
//!
//! The few words a component writes itself are English unless the app passes its
//! own ([`PagerWords`]); everything else they show (labels, messages, an error
//! page's heading) is the app's text already.

use askama::Template;
use askama::filters::HtmlSafe;
use axum::http::StatusCode;

use crate::flash::{Flash, Level};
use crate::pager::Pager;
use crate::request::RequestInfo;

/// The page's flash messages, each an alert (errors) or a status (the rest).
///
/// ```html
/// <div class="owt-alert owt-alert-success" role="status">Saved.</div>
/// ```
#[derive(Template)]
#[template(
    source = r#"{% for f in flashes %}<div class="owt-alert owt-alert-{{ f.level().as_str() }}" role="{% if f.level() == Level::Error %}alert{% else %}status{% endif %}">{{ f.text() }}</div>
{% endfor %}"#,
    ext = "html"
)]
pub struct Alerts<'a> {
    /// The messages, in order.
    pub flashes: &'a [Flash],
}
impl HtmlSafe for Alerts<'_> {}

/// A form's errors as one list; nothing when there are none.
#[derive(Template)]
#[template(
    source = r#"{% if !errors.is_empty() %}<ul class="owt-alert owt-alert-error" role="alert">{% for e in errors %}<li>{{ e }}</li>{% endfor %}</ul>
{% endif %}"#,
    ext = "html"
)]
pub struct Errors<'a, S: std::fmt::Display> {
    /// The sentences the person reads.
    pub errors: &'a [S],
}
impl<S: std::fmt::Display> HtmlSafe for Errors<'_, S> {}

/// A labelled input with its error or hint, wired for assistive technology
/// (`aria-invalid`, `aria-describedby`).
#[derive(Template, Clone, Debug)]
#[template(
    source = r#"{% let id = self.dom_id() %}<div class="owt-field">
<label class="owt-label" for="{{ id }}">{{ label }}</label>
{% if kind == "select" || kind == "textarea" %}<{{ kind }} class="owt-input{% if error.is_some() %} owt-input-invalid{% endif %}" id="{{ id }}" name="{{ name }}"{% else %}<input class="owt-input{% if error.is_some() %} owt-input-invalid{% endif %}" id="{{ id }}" name="{{ name }}" type="{{ kind }}"{% if kind != "password" && !value.is_empty() %} value="{{ value }}"{% endif %}{% endif %}{% if !autocomplete.is_empty() %} autocomplete="{{ autocomplete }}"{% endif %}{% if required %} required{% endif %}{% if autofocus %} autofocus{% endif %}{% if error.is_some() %} aria-invalid="true" aria-describedby="{{ id }}-error"{% else if !hint.is_empty() %} aria-describedby="{{ id }}-hint"{% endif %}>
{% if kind == "select" %}{% for (v, l) in options %}<option value="{{ v }}"{% if !value.is_empty() && *v == value %} selected{% endif %}>{{ l }}</option>
{% endfor %}</select>
{% else if kind == "textarea" %}{{ value }}</textarea>
{% endif %}{% if let Some(e) = error %}<p class="owt-field-error" id="{{ id }}-error">{{ e }}</p>
{% else if !hint.is_empty() %}<p class="owt-hint" id="{{ id }}-hint">{{ hint }}</p>
{% endif %}</div>
"#,
    ext = "html"
)]
pub struct Field<'a> {
    /// The input's `name`, and its `id` unless [`Field::id`] sets one.
    pub name: &'a str,
    /// The element `id`, when it must differ from the name: two forms on one page
    /// with a field of the same name would otherwise share ids, and the label's
    /// `for` and `aria-describedby` would point at the first. Empty: the name.
    pub id: &'a str,
    /// The label's text.
    pub label: &'a str,
    /// The input's `type`: `text`, `email`, `password`, `url`, `number`…, or
    /// `select` for a `<select>` of [`Field::options`], `textarea` for a `<textarea>`.
    pub kind: &'a str,
    /// What was typed, shown again after a refused submission. Never for a password.
    /// For a select, the value of the option shown selected.
    pub value: &'a str,
    /// A select's choices as `(value, label)` pairs, in order; empty for an input.
    pub options: &'a [(&'a str, &'a str)],
    /// Why the value was refused; replaces the hint.
    pub error: Option<&'a str>,
    /// A line under the field.
    pub hint: &'a str,
    /// The `autocomplete` token (`username`, `current-password`, `email`…).
    pub autocomplete: &'a str,
    /// The `required` attribute.
    pub required: bool,
    /// The `autofocus` attribute: the first field of a sign-in form.
    pub autofocus: bool,
}
impl HtmlSafe for Field<'_> {}

impl<'a> Field<'a> {
    /// A field of `kind`.
    #[must_use]
    pub fn new(kind: &'a str, name: &'a str, label: &'a str) -> Self {
        Self {
            name,
            id: "",
            label,
            kind,
            value: "",
            options: &[],
            error: None,
            hint: "",
            autocomplete: "",
            required: false,
            autofocus: false,
        }
    }

    /// A text field.
    #[must_use]
    pub fn text(name: &'a str, label: &'a str) -> Self {
        Self::new("text", name, label)
    }

    /// An email field, with `autocomplete="email"`.
    #[must_use]
    pub fn email(name: &'a str, label: &'a str) -> Self {
        Self::new("email", name, label).autocomplete("email")
    }

    /// A password field. Its value is never rendered; `autocomplete` says which
    /// password it is (`current-password`, `new-password`).
    #[must_use]
    pub fn password(name: &'a str, label: &'a str, autocomplete: &'a str) -> Self {
        Self::new("password", name, label).autocomplete(autocomplete)
    }

    /// A `<select>` of `options`, `(value, label)` pairs in order. [`Field::value`]
    /// names the selected one; with none matching, the browser shows the first. A
    /// placeholder choice is an option whose value is empty, with
    /// [`Field::required`] so the browser refuses it.
    #[must_use]
    pub fn select(name: &'a str, label: &'a str, options: &'a [(&'a str, &'a str)]) -> Self {
        Self {
            options,
            ..Self::new("select", name, label)
        }
    }

    /// A `<textarea>`, its [`Field::value`] as its text. The markup puts a line break
    /// after the opening tag, which HTML drops, so a value that starts with one keeps
    /// it.
    #[must_use]
    pub fn textarea(name: &'a str, label: &'a str) -> Self {
        Self::new("textarea", name, label)
    }

    /// An element `id` other than the name (see [`Field::id`]).
    #[must_use]
    pub fn id(mut self, id: &'a str) -> Self {
        self.id = id;
        self
    }

    /// The `id` the markup carries: the one set, else the name.
    #[must_use]
    pub fn dom_id(&self) -> &'a str {
        if self.id.is_empty() {
            self.name
        } else {
            self.id
        }
    }

    /// What was typed.
    #[must_use]
    pub fn value(mut self, value: &'a str) -> Self {
        self.value = value;
        self
    }

    /// Why it was refused, if it was.
    #[must_use]
    pub fn error(mut self, error: Option<&'a str>) -> Self {
        self.error = error;
        self
    }

    /// A line under the field.
    #[must_use]
    pub fn hint(mut self, hint: &'a str) -> Self {
        self.hint = hint;
        self
    }

    /// The `autocomplete` token.
    #[must_use]
    pub fn autocomplete(mut self, token: &'a str) -> Self {
        self.autocomplete = token;
        self
    }

    /// Required.
    #[must_use]
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// Focused when the page opens.
    #[must_use]
    pub fn autofocus(mut self) -> Self {
        self.autofocus = true;
        self
    }
}

/// A confirmation step for a destructive POST: a heading, a sentence saying what will
/// happen, and a form that posts to `action` only when the person presses the button,
/// with a way back that changes nothing. The app serves it from a GET and does the
/// work in the POST; nothing here asks the browser to run script.
///
/// `hidden` carries the values the POST needs (an id, a `next` address) as hidden
/// inputs. The page repeats no token: protection against cross-origin posts is the
/// app's [`CrossOrigin`](crate::csrf::CrossOrigin) layer.
#[derive(Template, Clone, Debug)]
#[template(
    source = r#"<section class="owt-confirm" role="alertdialog" aria-labelledby="owt-confirm-title" aria-describedby="owt-confirm-detail">
<h1 class="owt-confirm-title" id="owt-confirm-title">{{ title }}</h1>
<p class="owt-confirm-detail" id="owt-confirm-detail">{{ detail }}</p>
<form class="owt-confirm-form" method="post" action="{{ action }}">
{% for (n, v) in hidden %}<input type="hidden" name="{{ n }}" value="{{ v }}">
{% endfor %}<div class="owt-confirm-actions">
<button class="owt-button owt-button-danger" type="submit" autofocus>{{ confirm_label }}</button>
<a class="owt-button owt-button-quiet" href="{{ cancel_href }}">{{ cancel_label }}</a>
</div>
</form>
</section>
"#,
    ext = "html"
)]
#[non_exhaustive]
pub struct Confirm<'a> {
    /// Where the form posts.
    pub action: &'a str,
    /// The heading: the question, such as `Delete "Spring term"?`.
    pub title: &'a str,
    /// One sentence on what will happen, and whether it can be undone.
    pub detail: &'a str,
    /// The button that does it.
    pub confirm_label: &'a str,
    /// The link that backs out.
    pub cancel_label: &'a str,
    /// Where the way back goes.
    pub cancel_href: &'a str,
    /// Hidden inputs as `(name, value)` pairs, in order.
    pub hidden: &'a [(&'a str, &'a str)],
}
impl HtmlSafe for Confirm<'_> {}

impl<'a> Confirm<'a> {
    /// A confirmation of `title` that posts to `action`, with English button words and
    /// a way back to `cancel_href`.
    #[must_use]
    pub fn new(action: &'a str, title: &'a str, cancel_href: &'a str) -> Self {
        Self {
            action,
            title,
            detail: "",
            confirm_label: "Confirm",
            cancel_label: "Cancel",
            cancel_href,
            hidden: &[],
        }
    }

    /// The sentence under the heading.
    #[must_use]
    pub fn detail(mut self, detail: &'a str) -> Self {
        self.detail = detail;
        self
    }

    /// The words of the two choices, for a page in another language or a plainer verb
    /// (`Delete`).
    #[must_use]
    pub fn labels(mut self, confirm: &'a str, cancel: &'a str) -> Self {
        self.confirm_label = confirm;
        self.cancel_label = cancel;
        self
    }

    /// Hidden inputs the POST needs.
    #[must_use]
    pub fn hidden(mut self, hidden: &'a [(&'a str, &'a str)]) -> Self {
        self.hidden = hidden;
        self
    }
}

/// What one thing in a pager's row is. A kind may be added without a breaking release, so a
/// template's `{% match %}` on it (or a `match` in code) ends with a `_` arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// The link to the page before.
    Previous,
    /// A link to a page.
    Page,
    /// The page shown, not a link.
    Current,
    /// Pages skipped between the first or last and those near the current one.
    Gap,
    /// The link to the page after.
    Next,
}

/// One thing in a pager's row. A field may be added without a breaking release, so
/// it is read by name, never built or destructured as a whole.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Item {
    /// Where it links; empty for the current page and a gap.
    pub href: String,
    /// Its text: the page number, or empty.
    pub label: String,
    /// What it is.
    pub kind: Kind,
}

/// Page links for a [`Pager`]: previous, first, a gap, the pages near this one, a
/// gap, last, next; the rest of the query string kept. Nothing for one page.
///
/// Links are root-relative (`/items?q=cats&page=4`), built with
/// [`RequestInfo::url_with`], so they are the same links in a page and in a fragment
/// swapped into it. A fragment handler renders from the request re-pathed to its
/// page with [`RequestInfo::for_page`]; otherwise page 1, which has no query to
/// carry, would link to the bare fragment.
#[derive(Template, Clone, Debug)]
#[template(
    source = r#"{% if pager.is_paginated() %}<nav class="owt-pager" aria-label="{{ words.nav }}">
{% for item in self.items() %}{% match item.kind %}{% when Kind::Previous %}<a href="{{ item.href }}" rel="prev"><span aria-hidden="true">‹</span><span class="owt-sr">{{ words.previous }}</span></a>
{% when Kind::Next %}<a href="{{ item.href }}" rel="next"><span class="owt-sr">{{ words.next }}</span><span aria-hidden="true">›</span></a>
{% when Kind::Current %}<span class="owt-pager-current" aria-current="page">{{ item.label }}</span>
{% when Kind::Gap %}<span class="owt-pager-gap" aria-hidden="true">…</span>
{% when Kind::Page %}<a href="{{ item.href }}">{{ item.label }}</a>
{% endmatch %}{% endfor %}</nav>
{% endif %}"#,
    ext = "html"
)]
pub struct Pagination<'a> {
    /// The page shown.
    pub pager: Pager,
    /// The request, whose query the links keep.
    pub request: &'a RequestInfo,
    /// The query parameter that names the page; `page` for most lists.
    pub param: &'a str,
    /// What the links are called, for assistive technology.
    pub words: PagerWords<'a>,
}
impl HtmlSafe for Pagination<'_> {}

/// The words [`Pagination`] writes, read by assistive technology: the row's name and
/// the previous and next links'. English unless the app passes its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagerWords<'a> {
    /// The `nav`'s accessible name.
    pub nav: &'a str,
    /// The link to the page before.
    pub previous: &'a str,
    /// The link to the page after.
    pub next: &'a str,
}

impl PagerWords<'static> {
    /// `Pages`, `Previous page`, `Next page`.
    pub const ENGLISH: Self = Self {
        nav: "Pages",
        previous: "Previous page",
        next: "Next page",
    };
}

impl Default for PagerWords<'_> {
    fn default() -> Self {
        PagerWords::ENGLISH
    }
}

impl<'a> Pagination<'a> {
    /// Links for `pager` on `request`, with `?page=`, in English.
    #[must_use]
    pub fn new(pager: Pager, request: &'a RequestInfo) -> Self {
        Self {
            pager,
            request,
            param: "page",
            words: PagerWords::ENGLISH,
        }
    }

    /// In the page's language.
    #[must_use]
    pub fn words(mut self, words: PagerWords<'a>) -> Self {
        self.words = words;
        self
    }

    /// The link to page `n`. Page 1 drops the parameter, so the first page has one
    /// URL (what the list is reached by) rather than a second one for caches to hold.
    #[must_use]
    pub fn href(&self, n: usize) -> String {
        let value = (n != 1).then(|| n.to_string());
        self.request.url_with(self.param, value.as_deref())
    }

    /// The row, in order: what the template prints. Empty for one page.
    #[must_use]
    pub fn items(&self) -> Vec<Item> {
        let p = self.pager;
        if !p.is_paginated() {
            return Vec::new();
        }
        let page = |n: usize, kind: Kind| Item {
            href: if kind == Kind::Current {
                String::new()
            } else {
                self.href(n)
            },
            label: n.to_string(),
            kind,
        };
        let gap = Item {
            href: String::new(),
            label: String::new(),
            kind: Kind::Gap,
        };
        let mut items = Vec::new();
        if p.has_previous() {
            items.push(Item {
                label: String::new(),
                ..page(p.previous(), Kind::Previous)
            });
        }
        if p.number > 2 {
            items.push(page(1, Kind::Page));
        }
        if p.number > 3 {
            items.push(gap.clone());
        }
        // The pages within one of this one, inside the range: `Pager::is_near`, without
        // walking every page to find three.
        for n in p.number.saturating_sub(1).max(1)..=(p.number + 1).min(p.pages) {
            if n == p.number {
                items.push(page(n, Kind::Current));
            } else {
                items.push(page(n, Kind::Page));
            }
        }
        if p.pages > p.number + 2 {
            items.push(gap);
        }
        if p.pages > p.number + 1 {
            items.push(page(p.pages, Kind::Page));
        }
        if p.has_next() {
            items.push(Item {
                label: String::new(),
                ..page(p.next(), Kind::Next)
            });
        }
        items
    }
}

/// The body of an error page, for the app's shell to wrap: the status, a heading, a
/// sentence, and a way back. [`ErrorBody::for_status`] has English words; a page in
/// another language sets the fields itself.
#[derive(Template, Clone, Debug)]
#[template(
    source = r#"<section class="owt-errorpage">
<p class="owt-errorpage-code">{{ status }}</p>
<h1>{{ title }}</h1>
<p>{{ detail }}</p>
{% if !home.is_empty() %}<p><a href="{{ home }}">{{ home_label }}</a></p>
{% endif %}</section>
"#,
    ext = "html"
)]
pub struct ErrorBody<'a> {
    /// The HTTP status.
    pub status: u16,
    /// The heading.
    pub title: &'a str,
    /// One sentence for the person.
    pub detail: &'a str,
    /// Where the link goes; empty for no link.
    pub home: &'a str,
    /// The link's text.
    pub home_label: &'a str,
}
impl HtmlSafe for ErrorBody<'_> {}

impl ErrorBody<'static> {
    /// The usual words for `status`, with a link to `/`.
    #[must_use]
    pub fn for_status(status: StatusCode) -> Self {
        let (title, detail) = match status {
            StatusCode::NOT_FOUND => (
                "Page not found",
                "There is nothing at this address. It may have moved, or the link may be wrong.",
            ),
            StatusCode::FORBIDDEN => ("Not allowed", "Your account cannot open this page."),
            StatusCode::UNAUTHORIZED => ("Sign in first", "This page needs you to be signed in."),
            StatusCode::TOO_MANY_REQUESTS => {
                ("Too many requests", "Please wait a moment and try again.")
            }
            StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => (
                "That took too long",
                "The page did not finish in time. Please try again.",
            ),
            // `owt_web::Error::Unavailable`: a dependency is down, not a fault in the
            // app, so the words say "shortly", not "our side".
            StatusCode::SERVICE_UNAVAILABLE => (
                "Back in a moment",
                "Part of the service is unavailable right now. Please try again shortly.",
            ),
            s if s.is_client_error() => (
                "That request could not be handled",
                "Something in the request was not right.",
            ),
            _ => (
                "Something went wrong",
                "The problem is on our side. Please try again in a moment.",
            ),
        };
        Self {
            status: status.as_u16(),
            title,
            detail,
            home: "/",
            home_label: "Back to the start",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_render_each_message_escaped_with_a_role_by_level() {
        let flashes = [
            Flash(Level::Success, "Saved.".into()),
            Flash(Level::Error, "<b>No</b>".into()),
        ];
        let html = Alerts { flashes: &flashes }.render().unwrap();
        assert_eq!(
            html,
            "<div class=\"owt-alert owt-alert-success\" role=\"status\">Saved.</div>\n\
             <div class=\"owt-alert owt-alert-error\" role=\"alert\">&#60;b&#62;No&#60;/b&#62;</div>\n"
        );
        assert_eq!(Alerts { flashes: &[] }.render().unwrap(), "");
    }

    #[test]
    fn errors_are_one_list_or_nothing() {
        let none: [String; 0] = [];
        assert_eq!(Errors { errors: &none }.render().unwrap(), "");
        let html = Errors {
            errors: &["Too short.", "Too <similar>."],
        }
        .render()
        .unwrap();
        assert_eq!(
            html,
            "<ul class=\"owt-alert owt-alert-error\" role=\"alert\"><li>Too short.</li><li>Too &#60;similar&#62;.</li></ul>\n"
        );
    }

    #[test]
    fn a_field_carries_its_value_error_and_aria_wiring() {
        let html = Field::text("username", "Username")
            .value("a\"b")
            .required()
            .autofocus()
            .autocomplete("username")
            .hint("Letters and digits.")
            .render()
            .unwrap();
        assert!(html.contains(r#"<input class="owt-input" id="username" name="username" type="text" value="a&#34;b" autocomplete="username" required autofocus aria-describedby="username-hint">"#), "{html}");
        assert!(html.contains(r#"<p class="owt-hint" id="username-hint">Letters and digits.</p>"#));

        // A second form on the page: its own id, the same name, the wiring follows.
        let html = Field::text("username", "Username")
            .id("invite-username")
            .hint("Who to invite.")
            .render()
            .unwrap();
        assert!(
            html.contains(r#"<label class="owt-label" for="invite-username">"#),
            "{html}"
        );
        assert!(html.contains(r#"id="invite-username" name="username""#));
        assert!(html.contains(r#"aria-describedby="invite-username-hint""#));
        assert!(html.contains(r#"<p class="owt-hint" id="invite-username-hint">"#));
        assert!(!html.contains(r#"id="username""#));

        let html = Field::email("email", "Email")
            .value("x")
            .hint("hidden by the error")
            .error(Some("Enter a valid email address."))
            .render()
            .unwrap();
        assert!(
            html.contains(r#"class="owt-input owt-input-invalid""#),
            "{html}"
        );
        assert!(html.contains(r#"aria-invalid="true" aria-describedby="email-error""#));
        assert!(html.contains(
            r#"<p class="owt-field-error" id="email-error">Enter a valid email address.</p>"#
        ));
        assert!(!html.contains("hidden by the error"));
    }

    #[test]
    fn a_password_field_never_echoes_its_value() {
        let html = Field::password("password", "Password", "current-password")
            .value("hunter2")
            .render()
            .unwrap();
        assert!(!html.contains("hunter2"), "{html}");
        assert!(
            html.contains(r#"type="password""#)
                && html.contains(r#"autocomplete="current-password""#)
        );
    }

    #[test]
    fn a_textarea_holds_its_value_escaped_with_its_hint() {
        let html = Field::textarea("bio", "About you")
            .value("<hi>\nthere")
            .hint("A line or two.")
            .render()
            .unwrap();
        assert_eq!(
            html,
            "<div class=\"owt-field\">\n\
             <label class=\"owt-label\" for=\"bio\">About you</label>\n\
             <textarea class=\"owt-input\" id=\"bio\" name=\"bio\" aria-describedby=\"bio-hint\">\n\
             &#60;hi&#62;\nthere</textarea>\n\
             <p class=\"owt-hint\" id=\"bio-hint\">A line or two.</p>\n\
             </div>\n"
        );
    }

    #[test]
    fn a_select_marks_the_chosen_option_and_escapes_its_choices() {
        let options = [("", "Choose…"), ("ar", "Arkansas"), ("tn", "<Tennessee>")];
        let html = Field::select("state", "State", &options)
            .value("tn")
            .required()
            .error(Some("Pick one."))
            .render()
            .unwrap();
        assert_eq!(
            html,
            "<div class=\"owt-field\">\n\
             <label class=\"owt-label\" for=\"state\">State</label>\n\
             <select class=\"owt-input owt-input-invalid\" id=\"state\" name=\"state\" required \
             aria-invalid=\"true\" aria-describedby=\"state-error\">\n\
             <option value=\"\">Choose…</option>\n\
             <option value=\"ar\">Arkansas</option>\n\
             <option value=\"tn\" selected>&#60;Tennessee&#62;</option>\n\
             </select>\n\
             <p class=\"owt-field-error\" id=\"state-error\">Pick one.</p>\n\
             </div>\n"
        );
        // No `type` or `value` attribute on a select, and nothing selected by default.
        let plain = Field::select("state", "State", &options).render().unwrap();
        assert!(
            !plain.contains("type=") && !plain.contains("selected"),
            "{plain}"
        );
    }

    fn links(html: &str) -> Vec<(String, String)> {
        // (href, text) of each anchor, text with the `owt-sr` span stripped.
        html.split("<a href=\"")
            .skip(1)
            .map(|rest| {
                let (href, after) = rest.split_once('"').unwrap();
                let text = after
                    .split_once('>')
                    .unwrap()
                    .1
                    .split("</a>")
                    .next()
                    .unwrap();
                let text: String = text
                    .split('<')
                    .map(|part| part.split_once('>').map_or(part, |(_, t)| t))
                    .collect();
                (href.to_owned(), text)
            })
            .collect()
    }

    #[test]
    fn pagination_is_compact_and_keeps_the_rest_of_the_query() {
        let request = RequestInfo::at("/items?q=cats&page=5");
        let html = Pagination::new(
            Pager {
                number: 5,
                pages: 10,
            },
            &request,
        )
        .render()
        .unwrap();
        let got = links(&html);
        let hrefs: Vec<&str> = got.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(
            hrefs,
            [
                "/items?q=cats&#38;page=4",
                "/items?q=cats", // page 1 has no second URL
                "/items?q=cats&#38;page=4",
                "/items?q=cats&#38;page=6",
                "/items?q=cats&#38;page=10",
                "/items?q=cats&#38;page=6",
            ],
            "{html}"
        );
        let texts: Vec<&str> = got.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(texts, ["‹Previous page", "1", "4", "6", "10", "Next page›"]);
        assert!(html.contains(r#"<span class="owt-pager-current" aria-current="page">5</span>"#));
        assert_eq!(html.matches("owt-pager-gap").count(), 2);
    }

    #[test]
    fn pagination_at_the_edges_and_for_one_page() {
        let request = RequestInfo::at("/items");
        let html = Pagination::new(
            Pager {
                number: 1,
                pages: 3,
            },
            &request,
        )
        .render()
        .unwrap();
        let texts: Vec<String> = links(&html).into_iter().map(|(_, t)| t).collect();
        assert_eq!(texts, ["2", "3", "Next page›"], "{html}");
        assert!(!html.contains("owt-pager-gap"));
        let html = Pagination::new(
            Pager {
                number: 3,
                pages: 3,
            },
            &request,
        )
        .render()
        .unwrap();
        let got = links(&html);
        let texts: Vec<&str> = got.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(texts, ["‹Previous page", "1", "2"], "{html}");
        // No query left for page 1: the path itself, not `?`.
        assert_eq!(got[1].0, "/items");
        assert_eq!(got[2].0, "/items?page=2");
        assert_eq!(
            Pagination::new(
                Pager {
                    number: 1,
                    pages: 1
                },
                &request
            )
            .render()
            .unwrap(),
            ""
        );
    }

    #[test]
    fn pagination_speaks_the_pages_language() {
        let request = RequestInfo::at("/items?page=2");
        let html = Pagination::new(
            Pager {
                number: 2,
                pages: 3,
            },
            &request,
        )
        .words(PagerWords {
            nav: "Páginas",
            previous: "Página anterior",
            next: "Página siguiente",
        })
        .render()
        .unwrap();
        assert!(html.contains(r#"aria-label="Páginas""#), "{html}");
        let texts: Vec<String> = links(&html).into_iter().map(|(_, t)| t).collect();
        assert_eq!(texts, ["‹Página anterior", "1", "3", "Página siguiente›"]);
        assert!(!html.contains("Previous") && !html.contains("Next"));
    }

    #[test]
    fn pagination_in_a_fragment_links_to_the_page() {
        // Rendered by `GET /items/rows?page=2`, re-pathed to the page it belongs to.
        let request = RequestInfo::at("/items/rows?page=2").for_page("/items");
        let html = Pagination::new(
            Pager {
                number: 2,
                pages: 3,
            },
            &request,
        )
        .render()
        .unwrap();
        let hrefs: Vec<String> = links(&html).into_iter().map(|(h, _)| h).collect();
        assert_eq!(
            hrefs,
            ["/items", "/items", "/items?page=3", "/items?page=3"],
            "page 1 is the page, never the bare fragment: {html}"
        );
    }

    #[test]
    fn a_confirmation_posts_only_from_its_button_and_backs_out_by_a_link() {
        let html = Confirm::new("/terms/7/delete", "Delete \"Spring\"?", "/terms/7")
            .detail("This cannot be undone.")
            .labels("Delete", "Keep it")
            .hidden(&[("id", "7"), ("next", "/terms?a=1&b=2")])
            .render()
            .unwrap();
        assert!(
            html.contains(
                r#"<form class="owt-confirm-form" method="post" action="/terms/7/delete">"#
            ),
            "{html}"
        );
        assert!(
            html.contains(r#"<input type="hidden" name="id" value="7">"#),
            "{html}"
        );
        assert!(
            html.contains(r#"name="next" value="/terms?a=1&#38;b=2""#),
            "{html}"
        );
        assert!(
            html.contains(r#"type="submit" autofocus>Delete</button>"#),
            "{html}"
        );
        assert!(
            html.contains(r#"<a class="owt-button owt-button-quiet" href="/terms/7">Keep it</a>"#),
            "{html}"
        );
        assert!(html.contains("Delete &#34;Spring&#34;?</h1>"), "{html}");
        assert!(html.contains("This cannot be undone."), "{html}");
        // The way back is a link, never a second submit.
        assert_eq!(html.matches("type=\"submit\"").count(), 1, "{html}");
    }

    #[test]
    fn a_confirmation_escapes_what_the_app_passes_and_has_english_defaults() {
        let html = Confirm::new("/x\"><script>", "<b>Sure?</b>", "/back\"")
            .hidden(&[("n\"", "<v>")])
            .render()
            .unwrap();
        assert!(
            !html.contains("<script>") && !html.contains("<b>"),
            "{html}"
        );
        assert!(!html.contains("value=\"<v>"), "{html}");
        assert!(
            html.contains(">Confirm</button>") && html.contains(">Cancel</a>"),
            "{html}"
        );
        let bare = Confirm::new("/x", "Sure?", "/").render().unwrap();
        assert!(!bare.contains("type=\"hidden\""), "{bare}");
    }

    #[test]
    fn an_error_body_has_the_usual_words() {
        let html = ErrorBody::for_status(StatusCode::NOT_FOUND)
            .render()
            .unwrap();
        assert!(
            html.contains("<p class=\"owt-errorpage-code\">404</p>"),
            "{html}"
        );
        assert!(html.contains("<h1>Page not found</h1>"));
        assert!(html.contains("<a href=\"/\">Back to the start</a>"));
        let html = ErrorBody {
            home: "",
            ..ErrorBody::for_status(StatusCode::INTERNAL_SERVER_ERROR)
        }
        .render()
        .unwrap();
        assert!(
            html.contains("Something went wrong") && !html.contains("<a "),
            "{html}"
        );
        assert!(
            ErrorBody::for_status(StatusCode::IM_A_TEAPOT)
                .render()
                .unwrap()
                .contains("could not be handled")
        );
        let html = ErrorBody::for_status(StatusCode::SERVICE_UNAVAILABLE)
            .render()
            .unwrap();
        assert!(
            html.contains("<h1>Back in a moment</h1>") && html.contains("try again shortly"),
            "{html}"
        );
    }

    #[test]
    fn a_component_embeds_in_a_page_unescaped() {
        #[derive(Template)]
        #[template(source = "<main>{{ alerts }}</main>", ext = "html")]
        struct Page<'a> {
            alerts: Alerts<'a>,
        }
        let flashes = [Flash(Level::Info, "Hi".into())];
        let html = Page {
            alerts: Alerts { flashes: &flashes },
        }
        .render()
        .unwrap();
        assert_eq!(
            html,
            "<main><div class=\"owt-alert owt-alert-info\" role=\"status\">Hi</div>\n</main>"
        );
    }
}
