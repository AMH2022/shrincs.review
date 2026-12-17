//! Clean organizational mirror publications & three-tier maintainer/trusted feedback loop.
//! It makes no outbound call: the mirror jobs send events to `POST /internal/events`.
//!
//! - Never changes a finding's file or the `finding_hash` of a designation.
//! - Publications and feedback are add-only rows (v25), and every mutation is in the hash-chained audit log.
//! - Three tiers: `upstream_maintainer`, `implementer` and `shrincs_maintainer` have final say on a mirror classification;
//!   `trusted` can suggest one and never overrides them; what `community` writes is kept (enveloped) and changes nothing.
//! - When someone with final say flags `invalid`, `intended-behavior` or `severity-too-high`, a fresh `<FND>#second-look` review
//!   task opens, or the open one is named.
use crate::{
    audit::{AuditInput, append_audit},
    checker::{
        derive::is_finding_id,
        envelope::{envelope, new_boundary},
        loader::read_content,
        mirrors::{MirrorSignal, is_authoritative_mirror_tier, load_mirrors, parse_mirror_signals},
        model::RepoContent,
        replenish::MirrorUtility,
        text::neutralize,
        yaml,
    },
    context::Ctx, db::number, implementers::{is_implementer, trigger_second_look_from_mirror}, js, people::is_maintainer, util::{Object, Res, invalid, parse_json_or},
};
use indexmap::{IndexMap, IndexSet};
use parking_lot::Mutex;
use regex::Regex;
use rusqlite::params;
use serde_json::{Value, json};
use std::{collections::HashMap, path::Path, sync::LazyLock};

const MAX_FEEDBACK_BODY: usize = 16_000;

crate::row! {
    pub struct MirrorFeedbackRow {
        pub id: String,
        pub finding_id: String,
        pub mirror_key: String,
        pub mirror_repo: String,
        pub github_number: i64,
        pub github_event_id: String,
        pub actor_github_id: i64,
        pub actor_login: String,
        pub actor_tier: String,
        pub authoritative: i64,
        pub usefulness: Option<String>,
        pub disposition: Option<String>,
        pub severity_signal: Option<String>,
        pub body: String,
        pub labels_json: String,
        pub second_look_task: Option<String>,
        pub created_at: String,
    }
}

/// `FindingMirrorView`
pub struct FindingMirrorView {
    pub publications: Vec<Value>,
    /// `ResolvedMirrorClassification`, or null.
    pub classification: Value,
    pub feedback: Vec<Value>,
}

impl FindingMirrorView {
    pub fn is_empty(&self) -> bool {
        self.publications.is_empty() && self.feedback.is_empty()
    }
}

fn match_identity(list: &[Value], id: i64, login: &str) -> bool {
    let login = login.to_lowercase();
    list.iter().any(|item| match item {
        Value::Number(n) => n.as_f64() == Some(id as f64),
        Value::String(s) => (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && js::to_number(s) == id as f64) || s.to_lowercase() == login,
        _ => false,
    })
}

/// Determine actor trust tier for a mirror repository event.
pub fn resolve_mirror_actor_tier(ctx: &Ctx, mirror_key: &str, id: i64, login: &str, repo_permission: Option<&str>) -> Res<&'static str> {
    let mirrors = load_mirrors(Path::new(&*ctx.repo_root))?;
    let mirror = mirrors.iter().find(|m| m.key == mirror_key);
    if mirror.is_some_and(|m| match_identity(&m.upstream_maintainers, id, login)) {
        return Ok("upstream_maintainer");
    }
    if is_implementer(ctx, id)? {
        return Ok("implementer");
    }
    if is_maintainer(ctx, id) {
        return Ok("shrincs_maintainer");
    }
    let permission = repo_permission.unwrap_or("").to_lowercase();
    let reporter = || ctx.governance.trusted_reporters.iter().any(|r| r.get("id").and_then(Value::as_f64) == Some(id as f64));
    Ok(match permission.as_str() {
        "admin" | "maintain" => "upstream_maintainer",
        p if mirror.is_some_and(|m| match_identity(&m.trusted_reviewers, id, login)) || reporter() || matches!(p, "write" | "triage") => "trusted",
        _ => "community",
    })
}

fn next_feedback_id(ctx: &Ctx) -> Res<String> {
    let last = ctx.db.count("SELECT MAX(CAST(SUBSTR(id, 5) AS INTEGER)) AS max_n FROM mirror_feedback WHERE id LIKE 'MFB-%'", [])?;
    Ok(format!("MFB-{}", js::pad(last + 1, 6)))
}

/// `String(ev[key] ?? fallback)`
fn text(ev: &Object, key: &str, fallback: &str) -> String {
    ev.get(key).filter(|v| !v.is_null()).map_or_else(|| fallback.to_owned(), |v| js::string_of(Some(v)))
}

/// `Number(ev[key])` when it is a whole number above zero.
fn positive(ev: &Object, key: &str) -> Option<f64> {
    Some(js::number_of(ev.get(key))).filter(|n| n.is_finite() && n.fract() == 0.0 && *n > 0.0)
}

/// The finding, the mirror's key and its repository, as both events name them.
fn subject_of(ev: &Object) -> Res<(String, String, String)> {
    let (finding, key, repo) = (text(ev, "finding_id", ""), text(ev, "mirror_key", ""), text(ev, "mirror_repo", ""));
    if !is_finding_id(&finding) {
        return invalid("finding_id");
    }
    if key.is_empty() || !repo.to_lowercase().starts_with("shrincsnet/") {
        return invalid("mirror_repo must be inside shrincsnet/");
    }
    Ok((finding, key, repo))
}

/// Record (or update) a finding's publication on a clean organizational mirror fork (`POST /internal/events`).
pub fn record_mirror_published(ctx: &Ctx, ev: &Object, request_id: &str) -> Res<Value> {
    let (finding, key, repo) = subject_of(ev)?;
    let (kind, url, commit, state) = (text(ev, "kind", ""), text(ev, "github_url", ""), text(ev, "pinned_commit", ""), text(ev, "state", "open"));
    let branch = ev.get("branch").and_then(Value::as_str).map(js::trim).filter(|b| !b.is_empty());
    if !matches!(kind.as_str(), "issue" | "draft-pr" | "fix-pr") {
        return invalid("kind");
    }
    let Some(n) = positive(ev, "github_number") else { return invalid("github_number") };
    if !url.starts_with("https://github.com/shrincsnet/") {
        return invalid("github_url must be inside shrincsnet/");
    }
    if !(40..=64).contains(&commit.len()) || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return invalid("pinned_commit");
    }
    if !matches!(state.as_str(), "open" | "closed" | "merged") {
        return invalid("state");
    }
    let now = ctx.now_iso();
    ctx.db.tx(|| {
        ctx.db.run(
            "INSERT INTO mirror_publications (
            finding_id, mirror_key, mirror_repo, kind, github_number, github_url, branch, pinned_commit, state, published_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(finding_id, mirror_key) DO UPDATE SET
            kind = excluded.kind,
            github_number = excluded.github_number,
            github_url = excluded.github_url,
            branch = excluded.branch,
            pinned_commit = excluded.pinned_commit,
            state = excluded.state,
            updated_at = excluded.updated_at",
            params![finding, key, repo, kind, number(n), url, branch, commit, state, now, now],
        )?;
        append_audit(ctx, AuditInput {
            at: now.clone(), actor: "mirror-bridge".into(), op: "mirror.published", object: finding.clone(), new_state: Some(format!("{repo}#{}:{kind}:{state}", js::number_text(n))),
            request_id: request_id.into(), ..Default::default()
        })
    })?;
    Ok(json!({ "recorded": true, "finding_id": finding, "mirror_repo": repo, "github_number": js::num(n), "kind": kind, "state": state }))
}

/// Ingest feedback (labels, comment, PR review, or close/merge) from a clean mirror fork (`POST /internal/events`).
/// Idempotent on `github_event_id`. Authoritative pushback automatically queues a `<FND>#second-look` review round.
pub fn record_mirror_feedback(ctx: &Ctx, ev: &Object, request_id: &str) -> Res<Value> {
    let (finding, key, repo) = subject_of(ev)?;
    let event = text(ev, "github_event_id", "");
    let login = text(ev, "actor_login", "");
    let login = js::trim(&login);
    let labels: Vec<String> = ev.get("labels").and_then(Value::as_array).into_iter().flatten().map(|l| js::string_of(Some(l))).collect();
    let raw_body = js::slice(ev.get("body").and_then(Value::as_str).unwrap_or(""), 0, MAX_FEEDBACK_BODY);
    let Some(n) = positive(ev, "github_number") else { return invalid("github_number") };
    if event.is_empty() {
        return invalid("github_event_id");
    }
    let Some(actor) = positive(ev, "actor_github_id") else { return invalid("actor_github_id") };
    if login.is_empty() {
        return invalid("actor_login");
    }
    // Idempotent on github_event_id so webhook retries & reconciler replays never duplicate entries.
    if let Some(r) = ctx.db.get::<MirrorFeedbackRow>("SELECT * FROM mirror_feedback WHERE github_event_id = ? LIMIT 1", [&event])? {
        return Ok(json!({
            "duplicate": true, "id": r.id, "finding_id": r.finding_id, "actor_tier": r.actor_tier, "authoritative": r.authoritative == 1, "second_look_task": r.second_look_task,
        }));
    }
    // Every number up to 2^53 is an i64; above it no account has the ID.
    let tier = resolve_mirror_actor_tier(ctx, &key, actor as i64, login, ev.get("repo_permission").and_then(Value::as_str))?;
    let authoritative = is_authoritative_mirror_tier(tier);
    let mut signal = if authoritative || tier == "trusted" { parse_mirror_signals(&labels, &raw_body) } else { MirrorSignal::default() };
    // Also honor explicit PR approval / merge signal from authoritative maintainers when no label contradicts it.
    let approved = ev.get("review_state").and_then(Value::as_str).is_some_and(|s| s.to_lowercase() == "approved") || ev.get("pr_merged") == Some(&Value::Bool(true));
    if signal.usefulness.is_none() && authoritative && approved {
        (signal.usefulness, signal.disposition) = (Some("useful"), Some("confirmed"));
    }
    let MirrorSignal { usefulness, disposition, severity_signal, triggers_second_look } = signal;
    let now = ctx.now_iso();
    ctx.db.tx(|| {
        let id = next_feedback_id(ctx)?;
        let second_look = if authoritative && triggers_second_look { trigger_second_look_from_mirror(ctx, &finding, &format!("mirror:{login}"), request_id)? } else { None };
        ctx.db.run(
            "INSERT INTO mirror_feedback (
            id, finding_id, mirror_key, mirror_repo, github_number, github_event_id,
            actor_github_id, actor_login, actor_tier, authoritative,
            usefulness, disposition, severity_signal, body, labels_json, second_look_task, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                id, finding, key, repo, number(n), event, number(actor), login, tier, authoritative, usefulness, disposition, severity_signal, neutralize(&raw_body),
                js::stringify(&json!(labels)), second_look, now,
            ],
        )?;
        let said = disposition.or(usefulness).unwrap_or("comment");
        let queued = second_look.as_ref().map_or(String::new(), |t| format!(":second-look={t}"));
        append_audit(ctx, AuditInput {
            at: now.clone(), actor: format!("mirror:{login}"), op: "mirror.feedback", object: finding.clone(), new_state: Some(format!("{id}:{tier}:{said}{queued}")),
            request_id: request_id.into(), ..Default::default()
        })?;
        Ok(json!({
            "recorded": true, "id": id, "finding_id": finding, "actor_tier": tier, "authoritative": authoritative, "usefulness": usefulness, "disposition": disposition,
            "severity_signal": severity_signal, "second_look_task": second_look, "classification": resolve_classification(&feedback_of(ctx, &finding)?),
        }))
    })
}

/// The feedback on a finding, the latest first.
fn feedback_of(ctx: &Ctx, finding: &str) -> Res<Vec<MirrorFeedbackRow>> {
    ctx.db.all("SELECT * FROM mirror_feedback WHERE finding_id = ? ORDER BY created_at DESC, id DESC", [finding])
}

fn all_feedback(ctx: &Ctx) -> Res<Vec<MirrorFeedbackRow>> {
    ctx.db.all("SELECT * FROM mirror_feedback ORDER BY created_at DESC, id DESC", [])
}

fn entry(ctx: &Ctx, r: &MirrorFeedbackRow, boundary: &str) -> Value {
    let body = (!js::trim(&r.body).is_empty()).then(|| envelope(ctx, &r.body, &r.id, Some(r.actor_github_id), Some(boundary)));
    json!({
        "id": r.id, "finding_id": r.finding_id, "mirror_key": r.mirror_key, "mirror_repo": r.mirror_repo, "github_number": r.github_number, "actor_github_id": r.actor_github_id,
        "actor_login": r.actor_login, "actor_tier": r.actor_tier, "authoritative": r.authoritative == 1, "usefulness": r.usefulness, "disposition": r.disposition,
        "severity_signal": r.severity_signal, "body": body, "labels": parse_json_or(&r.labels_json, json!([])), "second_look_task": r.second_look_task, "created_at": r.created_at,
    })
}

/// The effective mirror classification of a finding, and the row that produced it.
fn resolve_classification_row<'a>(rows: impl IntoIterator<Item = &'a MirrorFeedbackRow>) -> Option<(Value, &'a MirrorFeedbackRow)> {
    let classifying: Vec<&MirrorFeedbackRow> = rows.into_iter().filter(|r| r.usefulness.is_some() || r.disposition.is_some() || r.severity_signal.is_some()).collect();
    let chosen = classifying.iter().find(|r| r.authoritative == 1).or_else(|| classifying.iter().find(|r| r.actor_tier == "trusted"))?;
    let value = json!({
        "finding_id": chosen.finding_id, "authoritative": chosen.authoritative == 1, "actor_tier": chosen.actor_tier, "actor_login": chosen.actor_login, "usefulness": chosen.usefulness,
        "disposition": chosen.disposition, "severity_signal": chosen.severity_signal, "second_look_task": chosen.second_look_task, "at": chosen.created_at,
    });
    Some((value, chosen))
}

/// The effective mirror classification of a finding, or null: the latest entry of someone with final say, and without one the
/// latest `trusted` one, with `authoritative: false`.
fn resolve_classification<'a>(rows: impl IntoIterator<Item = &'a MirrorFeedbackRow>) -> Value {
    resolve_classification_row(rows).map_or(Value::Null, |(v, _)| v)
}

/// Full enveloped mirror view for a finding (for the work packet, MCP `get` and auto-review). `boundary`: None draws one.
pub fn mirror_view_for_finding(ctx: &Ctx, finding: &str, boundary: Option<&str>) -> Res<FindingMirrorView> {
    let boundary = boundary.map_or_else(|| new_boundary(ctx), str::to_owned);
    let publications = ctx.db.all::<Value>("SELECT * FROM mirror_publications WHERE finding_id = ? ORDER BY published_at ASC", [finding])?;
    let feedback = feedback_of(ctx, finding)?;
    Ok(FindingMirrorView { publications, classification: resolve_classification(&feedback), feedback: feedback.iter().map(|r| entry(ctx, r, &boundary)).collect() })
}

/// The `mirrors` section of the snapshot. Draws a boundary.
pub fn mirror_snapshot_data(ctx: &Ctx) -> Res<Value> {
    let boundary = new_boundary(ctx);
    let publications = ctx.db.all::<Value>("SELECT * FROM mirror_publications ORDER BY published_at DESC, finding_id", [])?;
    let feedback: Vec<Value> = all_feedback(ctx)?.iter().map(|r| entry(ctx, r, &boundary)).collect();
    Ok(json!({ "publications": publications, "feedback": feedback }))
}

/// Resolved classifications by finding, and how many of each usefulness by resolved target pin key.
#[derive(Default)]
pub struct MirrorLearning {
    pub by_finding: IndexMap<String, Value>,
    pub utility_by_pin_key: IndexMap<String, MirrorUtility>,
}

/// `PIN-R4-bip-src` -> `bip-src`, `PIN-EXT-foo` -> `foo`.
fn strip_pin_prefix(pin: &str) -> &str {
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^PIN-(?:R[0-9]+|EXT)-").unwrap());
    PREFIX.find(pin).map_or(pin, |m| &pin[m.end()..])
}

/// Cached `mirror_key -> [pin_key, ...]` map built from `config/mirrors.yaml` + `repo.pins`, keyed by `repo_root`.
#[derive(Default)]
struct MirrorPinKeyCache(Mutex<HashMap<String, HashMap<String, Vec<String>>>>);

fn load_mirror_pin_key_map(root: &Path, repo: Option<&RepoContent>) -> HashMap<String, Vec<String>> {
    let Ok(bytes) = read_content(root, "config/mirrors.yaml") else { return HashMap::new() };
    let Ok(raw) = yaml::parse(&js::from_utf8(&bytes)) else { return HashMap::new() };
    let Some(mirrors) = raw.get("mirrors").and_then(Value::as_array) else { return HashMap::new() };
    let mut by_mirror = HashMap::new();
    for m in mirrors {
        let Some(key) = m.get("key").and_then(Value::as_str).map(js::trim).filter(|k| !k.is_empty()) else { continue };
        let mut pin_keys: IndexSet<String> = IndexSet::new();
        if let Some(pk) = m.get("pin_key").and_then(Value::as_str).map(js::trim).filter(|k| !k.is_empty()) {
            pin_keys.insert(strip_pin_prefix(pk).to_owned());
        }
        if let Some(extra) = m.get("extra_pin_keys").and_then(Value::as_array) {
            for item in extra {
                if let Some(pk) = item.as_str().map(js::trim).filter(|k| !k.is_empty()) {
                    pin_keys.insert(strip_pin_prefix(pk).to_owned());
                }
            }
        }
        if let (Some(repo), Some(src)) = (repo, m.get("source_repo").and_then(Value::as_str).map(js::trim).filter(|s| !s.is_empty())) {
            for pin in &repo.pins {
                if pin.str("repo").is_some_and(|r| r.eq_ignore_ascii_case(src)) {
                    let pk = pin.str("key").map(js::trim).filter(|k| !k.is_empty()).unwrap_or_else(|| strip_pin_prefix(pin.id()));
                    if !pk.is_empty() {
                        pin_keys.insert(pk.to_owned());
                    }
                }
            }
        }
        if !pin_keys.is_empty() {
            by_mirror.insert(key.to_owned(), pin_keys.into_iter().collect());
        }
    }
    by_mirror
}

fn mirror_pin_key_map(ctx: &Ctx) -> HashMap<String, Vec<String>> {
    let root_str = &*ctx.repo_root;
    if let Some(repo) = ctx.repo.as_deref() {
        let cache = repo.memo.get(MirrorPinKeyCache::default);
        let mut guard = cache.0.lock();
        if let Some(hit) = guard.get(root_str) {
            return hit.clone();
        }
        let built = load_mirror_pin_key_map(Path::new(root_str), Some(repo));
        guard.insert(root_str.to_owned(), built.clone());
        return built;
    }
    load_mirror_pin_key_map(Path::new(root_str), None)
}

fn resolve_target_pin_keys(by_mirror: &HashMap<String, Vec<String>>, mirror_key: &str) -> Vec<String> {
    if let Some(keys) = by_mirror.get(mirror_key).filter(|k| !k.is_empty()) {
        return keys.clone();
    }
    vec![strip_pin_prefix(mirror_key).to_owned()]
}

pub fn mirror_learning_index(ctx: &Ctx) -> Res<MirrorLearning> {
    let rows = all_feedback(ctx)?;
    if rows.is_empty() {
        return Ok(MirrorLearning::default());
    }
    let by_mirror = mirror_pin_key_map(ctx);
    let mut grouped: IndexMap<&str, Vec<&MirrorFeedbackRow>> = IndexMap::new();
    for r in &rows {
        grouped.entry(&r.finding_id).or_default().push(r);
    }
    let mut out = MirrorLearning::default();
    for (finding, list) in grouped {
        let Some((resolved, chosen)) = resolve_classification_row(list.iter().copied()) else { continue };
        for pin_key in resolve_target_pin_keys(&by_mirror, &chosen.mirror_key) {
            let stats = out.utility_by_pin_key.entry(pin_key).or_default();
            match resolved["usefulness"].as_str() {
                Some("useful") => stats.useful += 1,
                Some("not-useful") => stats.not_useful += 1,
                Some("needs-info") => stats.needs_info += 1,
                _ => {}
            }
        }
        out.by_finding.insert(finding.to_owned(), resolved);
    }
    Ok(out)
}
