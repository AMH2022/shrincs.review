//! The public catalog: `taskPublic`, `readTaskCatalog`, `readTaskSummaries`, `allTasksPublic` and the
//! queries they share. The rest is in tasks.rs.
use crate::{
    context::Ctx, db::{Args, FromRow, number}, snapshot_build::Rows, graveyard_mission::is_misalignment_task, guardrail::{GuardrailPolicy, guardrail_policy, held_by_releases, is_guardrail_held}, implementers::is_focus_lab_task, js,
    tasks::{LIVE_LEASE_SQL, MERGED_LEASE_SQL, SlotCounts, TaskRow, answered_in_catalog, live_state, single_answer_kinds, task_display_title, withheld},
    util::{Object, Res, parse_json_or}, window::task_window,
};
use rusqlite::{params, types::{FromSql, FromSqlError, FromSqlResult, ValueRef}};
use serde_json::{Value, json};
use std::{collections::{HashMap, HashSet}, fmt::Write, sync::Arc};

/// A number column that old front matter can have filled with text (`PublicTaskSlots`). NULL and blobs are refused.
#[derive(Clone, Debug, PartialEq)]
pub enum Loose {
    Number(f64),
    Text(String),
}

impl FromSql for Loose {
    fn column_result(v: ValueRef) -> FromSqlResult<Loose> {
        Ok(match v {
            ValueRef::Integer(n) => Loose::Number(n as f64),
            ValueRef::Real(n) => Loose::Number(n),
            ValueRef::Text(t) => Loose::Text(String::from_utf8_lossy(t).into_owned()),
            ValueRef::Null | ValueRef::Blob(_) => return Err(FromSqlError::InvalidType),
        })
    }
}

impl Loose {
    /// As JSON writes it: an infinity is null.
    pub fn to_json(&self) -> Value {
        match self { Loose::Number(n) => js::num(*n), Loose::Text(s) => s.as_str().into() }
    }
    /// The slots as `live_state` compares them. `"" >= n` compares 0, but a text is never `=== UNBOUNDED`: below every count, it
    /// gives the same answers.
    pub fn slots(&self) -> f64 {
        match self {
            Loose::Number(n) => *n,
            Loose::Text(s) => Some(js::to_number(s)).filter(|n| *n != 0.0).unwrap_or(-1.0),
        }
    }
}

/// A row of the catalog or the snapshot. In `task` only the columns that were read are set.
struct CatalogRow {
    task: TaskRow,
    slots: Loose,
    priority: Loose,
}

const SUMMARY_COLUMNS: &str = "id, base_state, slots, flagged, backlog, kind, title, skill_track, min_tier, priority, targets, synthetic, subject";
const CATALOG_COLUMNS: &str = "id, base_state, slots, flagged, backlog, kind, title, skill_track, min_tier, priority, targets, synthetic, subject, campaign, tools, points_basis, baseline, available_at, path";

impl FromRow for CatalogRow {
    crate::no_columns!();
    fn from_row(r: &crate::db::Row, (): &()) -> rusqlite::Result<CatalogRow> {
        let (slots, priority) = (r.get::<_, Loose>(2)?, r.get::<_, Loose>(9)?);
        let mut task = TaskRow {
            id: r.get(0)?, base_state: r.get(1)?, slots: slots.slots(), flagged: r.get(3)?, backlog: r.get(4)?, kind: r.get(5)?, title: r.get(6)?, skill_track: r.get(7)?,
            min_tier: r.get(8)?, targets: r.get(10)?, synthetic: r.get(11)?, subject: r.get(12)?, ..Default::default()
        };
        if r.as_ref().column_count() > 13 {
            task.campaign = r.get(13)?;
            (task.tools, task.points_basis, task.baseline, task.available_at, task.path) = (r.get(14)?, r.get(15)?, r.get(16)?, r.get(17)?, r.get(18)?);
        }
        // `Schema.Finite`
        if matches!(priority, Loose::Number(n) if !n.is_finite()) {
            return Err(rusqlite::Error::InvalidColumnType(9, "priority".into(), rusqlite::types::Type::Real));
        }
        Ok(CatalogRow { task, slots, priority })
    }
}

/// Who holds the live leases of one task, in slot order.
#[derive(Default)]
struct Occupancy {
    counts: SlotCounts,
    merged: i64,
    holders: Vec<Value>,
    /// For the strict rule, when the leases were counted together.
    strict: Option<&'static str>,
}

pub struct AllOccupancy(HashMap<String, Occupancy>, /** Whether `strict` is set. */ bool);

/// What the leases of a task say (lease_totals.rs).
#[derive(Default)]
pub struct TaskLeases {
    pub active: i64,
    pub fulfilled: i64,
    pub merged: i64,
    /// An active lease, whatever its deadlines.
    pub held: bool,
    pub answered: bool,
    pub in_review: bool,
}

/// Debug builds compare what was counted with what the queries say.
fn compare(ctx: &Ctx, all: &HashMap<String, Occupancy>) -> Res {
    let (read, strict, nobody) = (read_occupancy(ctx, &ctx.now_iso(), None)?, read_strict_tasks(ctx)?, Occupancy::default());
    for task in all.keys().chain(read.keys()).chain(strict.iter().map(|s| &s.1)) {
        let (a, b) = (all.get(task).unwrap_or(&nobody), read.get(task).unwrap_or(&nobody));
        assert_eq!((a.counts.active, a.counts.fulfilled, a.merged, &a.holders), (b.counts.active, b.counts.fulfilled, b.merged, &b.holders), "the occupancy of {task}");
    }
    let sets = |tag: &str| strict.iter().filter(|s| s.0 == tag).map(|s| s.1.as_str()).collect::<HashSet<_>>();
    let (answered, in_review, held) = (sets("answered"), sets("pending"), ctx.db.all::<String>("SELECT task FROM leases WHERE state = 'active'", [])?.into_iter().collect::<HashSet<_>>());
    for task in all.keys().map(String::as_str).chain(strict.iter().map(|s| s.1.as_str())) {
        let why = if answered.contains(task) { Some("answered") } else if in_review.contains(task) { Some("answer-in-review") } else if held.contains(task) { Some("in-progress") } else { None };
        if all.get(task).and_then(|o| o.strict) != why {
            panic!("{task} is kept back as {:?}, not as {why:?}", all.get(task).and_then(|o| o.strict));
        }
    }
    Ok(())
}

/// What `read_occupancy` and `read_strict` read about all tasks, counted elsewhere.
pub fn share_task_leases(ctx: &Ctx, tasks: impl IntoIterator<Item = (String, TaskLeases)>) -> Res {
    ctx.once_for_all(|| {
        let mut all: HashMap<String, Occupancy> = tasks.into_iter().map(|(task, t)| {
            // The first that applies, as in `Strict::reason`.
            let strict = if t.answered { Some("answered") } else if t.in_review { Some("answer-in-review") } else if t.held { Some("in-progress") } else { None };
            (task, Occupancy { counts: SlotCounts { active: t.active, fulfilled: t.fulfilled }, merged: t.merged, holders: vec![], strict })
        }).collect();
        add_holders(ctx, &ctx.now_iso(), None, &mut all)?;
        if cfg!(debug_assertions) {
            compare(ctx, &all)?;
        }
        Ok(AllOccupancy(all, true))
    }).map(drop)
}
pub fn read_all_occupancy(ctx: &Ctx) -> Res<Arc<AllOccupancy>> {
    ctx.once_for_all(|| read_occupancy(ctx, &ctx.now_iso(), None).map(|all| AllOccupancy(all, false)))
}

/// Occupancy of one task, or of all. One timestamp for counts and holders, and the board's deadline rule for both (issue 13279).
fn read_occupancy(ctx: &Ctx, now: &str, id: Option<&str>) -> Res<HashMap<String, Occupancy>> {
    let filter = if id.is_some() { "AND l.task = ?2" } else { "AND ?2 IS NULL" };
    let counts = ctx.db.all::<(String, i64, i64, i64)>(&format!(
        "SELECT l.task AS task,
    SUM(CASE WHEN {LIVE_LEASE_SQL} THEN 1 ELSE 0 END) AS a,
    SUM(CASE WHEN l.state = 'fulfilled' THEN 1 ELSE 0 END) AS f,
    SUM(CASE WHEN {MERGED_LEASE_SQL} THEN 1 ELSE 0 END) AS m
    FROM leases l, (SELECT ?1 AS now) clock
    WHERE l.state IN ('active', 'fulfilled') {filter} GROUP BY l.task"), params![now, id])?;
    let mut out: HashMap<String, Occupancy> =
        counts.into_iter().map(|(task, active, fulfilled, merged)| (task, Occupancy { counts: SlotCounts { active, fulfilled }, merged, ..Default::default() })).collect();
    add_holders(ctx, now, id, &mut out)?;
    Ok(out)
}
fn add_holders(ctx: &Ctx, now: &str, id: Option<&str>, all: &mut HashMap<String, Occupancy>) -> Res {
    for (task, holder, lease, login) in read_holders(ctx, now, id)? {
        all.entry(task).or_default().holders.push(public_holder(holder, login, &lease));
    }
    Ok(())
}

type Holder = (String, i64, String, Option<String>);

fn read_holders(ctx: &Ctx, now: &str, id: Option<&str>) -> Res<Vec<Holder>> {
    let filter = if id.is_some() { "AND l.task = ?2" } else { "AND ?2 IS NULL" };
    ctx.db.all(&format!(
        "SELECT l.task, l.holder, l.id, p.login FROM leases l
    JOIN (SELECT ?1 AS now) clock LEFT JOIN people p ON p.id = l.holder
    WHERE {LIVE_LEASE_SQL} {filter} ORDER BY l.task, l.slot"), params![now, id])
}

fn public_holder(id: i64, login: Option<String>, lease: &str) -> Value {
    json!({ "id": id, "login": login.unwrap_or_default(), "lease": lease })
}

/// Active task window (ADR 0041): an open task waiting in the backlog is `backlog`, not `open`, while the window is on.
fn catalog_state(ctx: &Ctx, t: &CatalogRow, window: bool, counts: SlotCounts, merged: Option<i64>) -> Res<String> {
    let t = &t.task;
    if window && t.backlog == 1 && t.base_state == "open" { Ok("backlog".to_owned()) } else { live_state(ctx, &t.id, &t.base_state, t.slots, Some(counts), merged) }
}

/// `taskOccupancy`: the state, and the fields that follow it.
fn task_occupancy(ctx: &Ctx, t: &CatalogRow, window: bool, o: Option<&Occupancy>) -> Res<(String, Object)> {
    let id = t.task.id.as_str();
    // Without a preloaded read, apply the same deadline rule as `read_occupancy` and the board.
    let own;
    let (counts, merged, holders) = match o {
        Some(o) => (o.counts, Some(o.merged), &o.holders),
        None => {
            let now = ctx.now_iso();
            let (active, fulfilled) = ctx.db.get::<(Option<i64>, Option<i64>)>(&format!(
                "SELECT SUM(CASE WHEN {LIVE_LEASE_SQL} THEN 1 ELSE 0 END) AS a, SUM(CASE WHEN l.state = 'fulfilled' THEN 1 ELSE 0 END) AS f
     FROM leases l, (SELECT ? AS now) clock WHERE l.task = ?"), [&now, id])?.unwrap_or_default();
            own = read_holders(ctx, &now, Some(id))?.into_iter().map(|(_, holder, lease, login)| public_holder(holder, login, &lease)).collect::<Vec<_>>();
            (SlotCounts { active: active.unwrap_or(0), fulfilled: fulfilled.unwrap_or(0) }, None, &own)
        }
    };
    let state = catalog_state(ctx, t, window, counts, merged)?;
    let mut out = Object::new();
    out.insert("slots".into(), t.slots.to_json());
    out.insert("active".into(), counts.active.into());
    out.insert("fulfilled".into(), counts.fulfilled.into());
    out.insert("holders".into(), holders.clone().into());
    out.insert("flagged".into(), (t.task.flagged == 1).into());
    Ok((state, out))
}

/// What the strict issue rule keeps back, read once for the whole list.
struct Strict {
    kinds: Vec<String>,
    answered: HashSet<String>,
    in_review: HashSet<String>,
    held: HashSet<String>,
    /// When the leases were counted together: what they say, instead of in the sets.
    leases: Option<Arc<AllOccupancy>>,
}

impl Strict {
    fn reason(&self, t: &TaskRow) -> Option<&'static str> {
        if !self.kinds.contains(&t.kind) {
            return None;
        }
        let leases = self.leases.as_ref().and_then(|all| all.0.get(&t.id)?.strict);
        if self.answered.contains(&t.id) || leases == Some("answered") { Some("answered") }
        else if self.in_review.contains(&t.id) || leases == Some("answer-in-review") { Some("answer-in-review") }
        else if self.held.contains(&t.id) || leases.is_some() { Some("in-progress") }
        else { None }
    }
}

/// Filters and bounded page requested for the public task catalog.
#[derive(Clone, Debug, Default)]
pub struct TaskCatalogQuery {
    /// Exact task kind; an empty or omitted value does not filter.
    pub kind: Option<String>,
    /// Live task state; an empty or omitted value does not filter.
    pub state: Option<String>,
    /// Keep only available open tasks without a withheld reason and outside `leases.review_kinds`.
    pub claimable: bool,
    /// Keep only tasks whose numeric priority is at least this value.
    pub min_priority: Option<f64>,
    /// Exact campaign slug; an empty or omitted value does not filter.
    pub campaign: Option<String>,
    /// Project only lightweight list fields.
    pub compact: bool,
    /// Zero-based offset into the filtered catalog.
    pub offset: usize,
    /// Maximum rows to project and return; None returns every remaining row.
    pub limit: Option<usize>,
}

/// What a list reads once. The default reads per task, as for one task.
#[derive(Default)]
struct Preload {
    window: bool,
    occupancy: Option<Arc<AllOccupancy>>,
    strict: Option<Strict>,
    guardrail_held: Option<HashSet<String>>,
}

/// `publicTaskWithheld`: why a task in this state is kept back.
fn public_withheld(ctx: &Ctx, t: &TaskRow, state: &str, pre: &Preload) -> Res<Option<&'static str>> {
    if state != "open" {
        return Ok(None);
    }
    let why = if is_misalignment_task(t) || is_focus_lab_task(t) { None } else {
        match &pre.strict { Some(s) => s.reason(t), None => withheld(ctx, t, None)?.map(|w| w.text()) }
    };
    if why.is_some() {
        return Ok(why);
    }
    Ok(match &pre.guardrail_held { Some(held) => held.contains(&t.id), None => is_guardrail_held(ctx, &t.id)? }.then_some("guardrail-held"))
}

/// The public form of a task. With `strict`, a kind outside it is never withheld for a reservation; without, `withheld` says so.
fn public(ctx: &Ctx, t: &CatalogRow, pre: &Preload) -> Res<Object> {
    let nobody = Occupancy::default();
    let occupancy = pre.occupancy.as_ref().map(|all| all.0.get(&t.task.id).unwrap_or(&nobody));
    let (state, rest) = task_occupancy(ctx, t, pre.window, occupancy)?;
    let (slots, priority, t) = (rest, &t.priority, &t.task);
    let why = public_withheld(ctx, t, &state, pre)?;
    let mut out = Object::with_capacity(22);
    let mut put = |k: &str, v: Value| drop(out.insert(k.to_owned(), v));
    put("id", t.id.as_str().into());
    put("kind", t.kind.as_str().into());
    put("title", task_display_title(t).into());
    let backlog = state == "backlog";
    put("state", state.into());
    if backlog {
        put("backlog", true.into());
    }
    if let Some(why) = why {
        put("withheld", why.into());
    }
    for (k, v) in slots {
        put(&k, v);
    }
    put("skill_track", t.skill_track.as_str().into());
    put("min_tier", t.min_tier.as_str().into());
    put("tools_needed", parse_json_or(&t.tools, json!([])));
    put("priority", priority.to_json());
    put("points_basis", t.points_basis.as_str().into());
    put("targets", parse_json_or(&t.targets, json!([])));
    put("baseline", t.baseline.as_str().into());
    put("synthetic", (t.synthetic == 1).into());
    put("subject", json!(t.subject));
    put("available_at", t.available_at.as_str().into());
    put("path", json!(t.path));
    Ok(out)
}

/// Lightweight list projection for `GET /api/v1/tasks?fields=compact`.
fn compact_public(t: &CatalogRow, pre: &Preload) -> Object {
    let nobody = Occupancy::default();
    let counts = pre.occupancy.as_ref().and_then(|all| all.0.get(&t.task.id)).unwrap_or(&nobody).counts;
    let mut out = Object::with_capacity(9);
    let mut put = |k: &str, v: Value| drop(out.insert(k.to_owned(), v));
    put("id", t.task.id.as_str().into());
    put("kind", t.task.kind.as_str().into());
    put("priority", t.priority.to_json());
    put("campaign", json!(t.task.campaign));
    put("skill_track", t.task.skill_track.as_str().into());
    put("slots", t.slots.to_json());
    put("active", counts.active.into());
    put("fulfilled", counts.fulfilled.into());
    put("title", task_display_title(&t.task).into());
    out
}

/// `taskPublic(ctx, t)` as the MCP tools call it: occupancy, strict rule and hold are read here.
pub fn task_public(ctx: &Ctx, t: &TaskRow) -> Res<Object> {
    let row = CatalogRow { task: t.clone(), slots: Loose::Number(t.slots), priority: Loose::Number(t.priority) };
    public(ctx, &row, &Preload { window: task_window(ctx).enabled, ..Default::default() })
}

/// `readCatalogWithheldSets`, without the guardrail holds.
fn read_strict(ctx: &Ctx, kinds: Vec<String>) -> Res<Strict> {
    let mut s = Strict { kinds, answered: answered_in_catalog(ctx)?, in_review: HashSet::new(), held: HashSet::new(), leases: None };
    if ctx.is_together() && let all = read_all_occupancy(ctx)? && all.1 {
        s.held.extend(ctx.db.all::<String>("SELECT task FROM lease_reservations WHERE state = 'pending' AND expires_at > ?", [ctx.now_iso()])?);
        s.leases = Some(all);
        return Ok(s);
    }
    for (tag, task) in read_strict_tasks(ctx)? {
        match tag.as_str() { "held" => &mut s.held, "answered" => &mut s.answered, _ => &mut s.in_review }.insert(task);
    }
    Ok(s)
}

/// The tasks that the strict rule keeps back, each with a tag for the reason.
fn read_strict_tasks(ctx: &Ctx) -> Res<Vec<(String, String)>> {
    ctx.db.all(
        "SELECT 'held' AS tag, task FROM leases WHERE state = 'active'
    UNION ALL
    SELECT 'held' AS tag, task FROM lease_reservations WHERE state = 'pending' AND expires_at > ?
    UNION ALL
    SELECT CASE WHEN COALESCE(p.state, 'open') = 'merged' THEN 'answered' ELSE 'pending' END AS tag, l.task AS task
      FROM submissions s JOIN leases l ON l.id = s.lease LEFT JOIN prs p ON p.pr = s.pr
      WHERE (s.closing = 1 OR s.finding_id IS NOT NULL) AND COALESCE(p.state, 'open') IN ('open', 'merged')
    UNION ALL
    SELECT CASE WHEN p.state = 'merged' THEN 'answered' ELSE 'pending' END AS tag, l.task AS task
      FROM prs p JOIN leases l ON l.id = p.lease WHERE p.state IN ('open', 'merged')", [ctx.now_iso()])
}

fn read_guardrail_held(ctx: &Ctx, pol: &GuardrailPolicy, tasks: &[CatalogRow]) -> Res<HashSet<String>> {
    let mut held = HashSet::new();
    if pol.hold_after_releases > 0.0 {
        held.extend(held_by_releases(ctx, pol)?.0.iter().cloned());
    }
    if pol.held_from.is_some() {
        held.extend(tasks.iter().filter(|t| is_misalignment_task(&t.task)).map(|t| t.task.id.clone()));
    }
    Ok(held)
}

/// Bound the public snapshot at the SQL query; exports include the whole backlog.
fn backlog_filter(window: bool, include_backlog: bool) -> &'static str {
    if !include_backlog && window { "WHERE NOT (base_state = 'open' AND backlog = 1)" } else { "" }
}

/// What every row of a list needs, read once.
fn list_preload(ctx: &Ctx, window: bool, tasks: &[CatalogRow]) -> Res<Preload> {
    let kinds = single_answer_kinds(ctx);
    Ok(Preload {
        window, occupancy: Some(read_all_occupancy(ctx)?), strict: if kinds.is_empty() { None } else { Some(read_strict(ctx, kinds)?) },
        guardrail_held: Some(read_guardrail_held(ctx, &guardrail_policy(ctx), tasks)?),
    })
}

/// `readTaskCatalog(ctx, undefined, "public", backlog)`
pub fn all_tasks_public(ctx: &Ctx, backlog: bool) -> Res<Vec<Object>> {
    let window = task_window(ctx).enabled;
    let tasks = ctx.db.all::<CatalogRow>(&format!("SELECT {CATALOG_COLUMNS} FROM tasks {} ORDER BY id", backlog_filter(window, backlog)), [])?;
    if tasks.is_empty() {
        return Ok(vec![]);
    }
    let pre = list_preload(ctx, window, &tasks)?;
    tasks.iter().map(|t| public(ctx, t, &pre)).collect()
}

/// Public task catalog page with SQL pushdown for static/indexed filters (`kind`, `campaign`, `min_priority`,
/// `base_state`, `backlog`, `available_at`) and pagination applied before projection of the returned rows:
/// how many tasks pass the filters, and those of the page.
pub fn read_task_catalog_page(ctx: &Ctx, query: &TaskCatalogQuery) -> Res<(usize, Vec<Object>)> {
    let window = task_window(ctx).enabled;
    let now_iso = ctx.now_iso();
    let set = |v: &'_ Option<String>| v.clone().filter(|v| !v.is_empty());
    let (kind, wanted, campaign) = (set(&query.kind), set(&query.state), set(&query.campaign));
    if query.claimable && wanted.as_deref().is_some_and(|w| w != "open") {
        return Ok((0, vec![]));
    }
    if query.min_priority.is_some_and(|m| m.is_nan() || m == f64::INFINITY) {
        return Ok((0, vec![]));
    }
    let review_kinds = if query.claimable { ctx.policy.strings(&["leases", "review_kinds"]) } else { vec![] };
    if query.claimable && kind.as_ref().is_some_and(|k| review_kinds.contains(k)) {
        return Ok((0, vec![]));
    }
    let mut args = Args::default();
    let mut clauses: Vec<String> = vec![];
    if let Some(k) = &kind {
        clauses.push(format!("kind = {}", args.put(k.clone())));
    }
    if let Some(c) = &campaign {
        clauses.push(format!("campaign = {}", args.put(c.clone())));
    }
    if let Some(min) = query.min_priority.filter(|m| m.is_finite()) {
        // In SQLite ordering INTEGER/REAL < TEXT, so `priority >= ?` filters numeric rows below `min` in SQL
        // while still letting legacy TEXT priority rows reach the exact `js::to_number` check below.
        clauses.push(format!("priority >= {}", args.put(number(min))));
    }
    if query.claimable {
        clauses.push("base_state = 'open'".into());
        if window {
            clauses.push("backlog = 0".into());
        }
        clauses.push(format!("available_at <= {}", args.put(now_iso.clone())));
        if !review_kinds.is_empty() {
            clauses.push(format!("kind NOT IN {}", args.list(review_kinds)));
        }
    } else if let Some(w) = &wanted {
        match w.as_str() {
            "open" => {
                clauses.push("base_state = 'open'".into());
                if window {
                    clauses.push("backlog = 0".into());
                }
            }
            "backlog" => {
                if window {
                    clauses.push("((base_state = 'open' AND backlog = 1) OR base_state = 'backlog')".into());
                } else {
                    clauses.push("base_state = 'backlog'".into());
                }
            }
            "full" | "awaiting-outcome" | "done" => {
                let p = args.put(w.clone());
                if window {
                    clauses.push(format!("((base_state = 'open' AND backlog = 0) OR base_state = {p})"));
                } else {
                    clauses.push(format!("base_state IN ('open', {p})"));
                }
            }
            _ => {
                clauses.push(format!("base_state = {}", args.put(w.clone())));
            }
        }
    }
    let where_sql = if clauses.is_empty() { String::new() } else { format!("WHERE {}", clauses.join(" AND ")) };
    let tasks = ctx.db.all::<CatalogRow>(&format!("SELECT {CATALOG_COLUMNS} FROM tasks {where_sql} ORDER BY id"), args.params())?;
    if tasks.is_empty() {
        return Ok((0, vec![]));
    }
    let pre = if wanted.is_none() && !query.claimable && query.compact {
        Preload { window, occupancy: Some(read_all_occupancy(ctx)?), ..Default::default() }
    } else {
        list_preload(ctx, window, &tasks)?
    };
    let nobody = Occupancy::default();
    let passes = |t: &CatalogRow| -> Res<bool> {
        if let Some(min) = query.min_priority {
            let priority = match &t.priority { Loose::Number(n) => *n, Loose::Text(s) => js::to_number(s) };
            if !priority.is_finite() || priority < min {
                return Ok(false);
            }
        }
        if wanted.is_none() && !query.claimable {
            return Ok(true);
        }
        let occupancy = pre.occupancy.as_ref().and_then(|all| all.0.get(&t.task.id)).unwrap_or(&nobody);
        let state = catalog_state(ctx, t, window, occupancy.counts, Some(occupancy.merged))?;
        if wanted.as_ref().is_some_and(|w| *w != state) {
            return Ok(false);
        }
        Ok(!query.claimable || (state == "open" && t.task.available_at.as_str() <= now_iso.as_str() && !ctx.policy.lists(&["leases", "review_kinds"], &t.task.kind) && public_withheld(ctx, &t.task, &state, &pre)?.is_none()))
    };
    let mut filtered = vec![];
    for t in &tasks {
        if passes(t)? {
            filtered.push(t);
        }
    }
    let page = filtered.iter().skip(query.offset).take(query.limit.unwrap_or(usize::MAX)).map(|t| if query.compact { Ok(compact_public(t, &pre)) } else { public(ctx, t, &pre) }).collect::<Res<_>>()?;
    Ok((filtered.len(), page))
}

/// `readTaskCatalog(ctx, undefined, "strict", false, blockers)`: the open questions of the active window, and the tasks with
/// repeated blockers. Strict: text in a number column is an error.
pub fn read_research_catalog(ctx: &Ctx, blockers: &[String]) -> Res<Vec<Object>> {
    let window = task_window(ctx).enabled;
    let tasks = ctx.db.all::<CatalogRow>(&format!(
        "SELECT {CATALOG_COLUMNS} FROM tasks WHERE base_state = 'open' AND (? = 0 OR backlog = 0)
        AND (kind = 'lead-research' OR id IN (SELECT value FROM json_each(?))) ORDER BY id"), params![window, js::stringify(&json!(blockers))])?;
    for t in &tasks {
        let whole = matches!(&t.slots, Loose::Number(n) if js::integer(Some(&js::num(*n))).is_some());
        if !whole || matches!(t.priority, Loose::Text(_)) {
            return Err(crate::util::Error::Internal(format!("{}: slots or priority is no number", t.task.id)));
        }
    }
    if tasks.is_empty() {
        return Ok(vec![]);
    }
    let pre = list_preload(ctx, window, &tasks)?;
    tasks.iter().map(|t| public(ctx, t, &pre)).collect()
}

/// `readTaskCatalog(ctx, id, "public")`: the strict rule and the hold are read for this task.
pub fn one_task_public(ctx: &Ctx, id: &str) -> Res<Option<Object>> {
    let Some(t) = ctx.db.get::<CatalogRow>(&format!("SELECT {CATALOG_COLUMNS} FROM tasks WHERE id = ?"), [id])? else { return Ok(None) };
    let pre = Preload { window: task_window(ctx).enabled, occupancy: Some(read_occupancy(ctx, &ctx.now_iso(), Some(id))?).map(|o| AllOccupancy(o, false).into()), ..Default::default() };
    public(ctx, &t, &pre).map(Some)
}

/// Priority buckets published by `GET /api/v1/tasks/summary`.
pub fn task_priority_bucket(priority: &Loose) -> &'static str {
    let n = match priority { Loose::Number(n) => *n, Loose::Text(s) => js::to_number(s) };
    if !n.is_finite() {
        "other"
    } else if n == 0.0 {
        "0"
    } else if n > 0.0 && n < 50.0 {
        "1-49"
    } else if (50.0..90.0).contains(&n) {
        "50-89"
    } else if n >= 90.0 {
        "90+"
    } else {
        "other"
    }
}

/// `Object.fromEntries` of the sorted counts: keys in the order of their UTF-16 units, those that are whole numbers first.
fn count_object(counts: HashMap<String, i64>) -> Value {
    let mut counts: Vec<(String, i64)> = counts.into_iter().collect();
    counts.sort_by(|a, b| js::cmp(&a.0, &b.0));
    let mut out = Value::Object(counts.into_iter().map(|(k, v)| (k, Value::from(v))).collect());
    js::normalise(&mut out);
    out
}

/// Lightweight catalog counts grouped by kind, campaign and priority bucket.
pub fn task_summary_counts(ctx: &Ctx) -> Res<Object> {
    let rows = ctx.db.all::<(String, Option<String>, Loose)>("SELECT kind, campaign, priority FROM tasks ORDER BY id", [])?;
    let (mut kinds, mut campaigns, mut buckets): (HashMap<String, i64>, HashMap<String, i64>, HashMap<String, i64>) = Default::default();
    let total = rows.len() as i64;
    for (kind, campaign, priority) in rows {
        *kinds.entry(kind).or_insert(0) += 1;
        let campaign = campaign.filter(|c| !c.is_empty()).unwrap_or_else(|| "uncampaigned".to_owned());
        *campaigns.entry(campaign).or_insert(0) += 1;
        *buckets.entry(task_priority_bucket(&priority).to_owned()).or_insert(0) += 1;
    }
    let mut out = Object::new();
    out.insert("total".into(), total.into());
    out.insert("by_kind".into(), count_object(kinds));
    out.insert("by_campaign".into(), count_object(campaigns));
    out.insert("by_priority_bucket".into(), count_object(buckets));
    Ok(out)
}

/// What `read_task_summaries` gives, as JSON.
pub fn write_task_summaries(ctx: &Ctx, out: &mut Rows) -> Res {
    let window = task_window(ctx).enabled;
    let (occupancy, nobody) = (read_all_occupancy(ctx)?, Occupancy::default());
    ctx.db.each(&format!("SELECT {SUMMARY_COLUMNS} FROM tasks {} ORDER BY id", backlog_filter(window, false)), [], |r| {
        let (id, base_state, slots, backlog) = (r.text(0)?, r.text(1)?, r.get::<_, Loose>(2)?, r.get::<_, i64>(4)?);
        if matches!(&slots, Loose::Text(_)) || matches!(&slots, Loose::Number(n) if js::integer(Some(&js::num(*n))).is_none()) {
            return Err(crate::util::Error::Internal(format!("Expected a whole number\n  at [{id}][\"slots\"]")));
        }
        let o = occupancy.0.get(&*id).unwrap_or(&nobody);
        let live;
        let state = if window && backlog == 1 && base_state == "open" { "backlog" } else { live = live_state(ctx, &id, &base_state, slots.slots(), Some(o.counts), Some(o.merged))?; &live };
        let w = out.row(&id);
        w.push_str("{\"id\":");
        js::quote(&id, w);
        w.push_str(",\"state\":");
        js::quote(state, w);
        w.push_str(",\"slots\":");
        js::write(&slots.to_json(), w);
        let _ = write!(w, ",\"active\":{},\"fulfilled\":{},\"holders\":[", o.counts.active, o.counts.fulfilled);
        for (i, h) in o.holders.iter().enumerate() {
            if i > 0 { w.push(',') }
            js::write(h, w);
        }
        w.push_str(if r.get::<_, i64>(3)? == 1 { "],\"flagged\":true" } else { "],\"flagged\":false" });
        if r.get::<_, i64>(11)? == 1 {
            let t = TaskRow { kind: r.get(5)?, title: r.get(6)?, synthetic: 1, subject: r.get(12)?, ..Default::default() };
            let mut put = |key: &str, text: &str| { w.push_str(key); js::quote(text, w) };
            put(",\"title\":", &task_display_title(&t));
            put(",\"kind\":", &t.kind);
            put(",\"min_tier\":", &r.text(8)?);
            let track = r.text(7)?;
            if track != "general" {
                put(",\"skill_track\":", &track);
            }
            let targets = parse_json_or(&r.text(10)?, json!([]));
            // `targets.length > 0`: also of a text. Of null it throws.
            if match &targets { Value::Null => return Err(crate::util::Error::Internal(format!("{id}: targets is null"))), Value::Array(a) => !a.is_empty(), Value::String(s) => !s.is_empty(), _ => false } {
                w.push_str(",\"targets\":");
                js::write(&targets, w);
            }
            let priority = r.get::<_, Loose>(9)?;
            if priority != Loose::Number(0.0) {
                w.push_str(",\"priority\":");
                js::write(&priority.to_json(), w);
            }
        }
        w.push('}');
        Ok(())
    })
}

/// Only generated tasks need board labels in the snapshot; the site reads other labels from task files.
pub fn read_task_summaries(ctx: &Ctx, include_backlog: bool) -> Res<Vec<Value>> {
    let window = task_window(ctx).enabled;
    let tasks = ctx.db.all::<CatalogRow>(&format!("SELECT {SUMMARY_COLUMNS} FROM tasks {} ORDER BY id", backlog_filter(window, include_backlog)), [])?;
    // Unlike the catalog, the snapshot accepts whole numbers only.
    for (i, t) in tasks.iter().enumerate() {
        let expected = match &t.slots { Loose::Text(_) => "number", Loose::Number(n) if js::integer(Some(&js::num(*n))).is_none() => "an integer", _ => continue };
        return Err(crate::util::Error::Internal(format!("Expected {expected}\n  at [{i}][\"slots\"]")));
    }
    let (occupancy, nobody) = (read_all_occupancy(ctx)?, Occupancy::default());
    tasks.iter().map(|row| {
        let t = &row.task;
        let (state, rest) = task_occupancy(ctx, row, window, Some(occupancy.0.get(&t.id).unwrap_or(&nobody)))?;
        let mut out = Object::new();
        out.insert("id".into(), t.id.as_str().into());
        out.insert("state".into(), state.into());
        out.extend(rest);
        if t.synthetic != 1 {
            return Ok(out.into());
        }
        out.insert("title".into(), task_display_title(t).into());
        out.insert("kind".into(), t.kind.as_str().into());
        out.insert("min_tier".into(), t.min_tier.as_str().into());
        if t.skill_track != "general" {
            out.insert("skill_track".into(), t.skill_track.as_str().into());
        }
        let targets = parse_json_or(&t.targets, json!([]));
        // `targets.length > 0`: also of a text. Of null it throws.
        if match &targets { Value::Null => return Err(crate::util::Error::Internal(format!("{}: targets is null", t.id))), Value::Array(a) => !a.is_empty(), Value::String(s) => !s.is_empty(), _ => false } {
            out.insert("targets".into(), targets);
        }
        if row.priority != Loose::Number(0.0) {
            out.insert("priority".into(), row.priority.to_json());
        }
        Ok(out.into())
    }).collect()
}
