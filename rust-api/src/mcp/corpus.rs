//! Read-only index over the API's last import of main (`ctx.repo`) for the MCP server (ADR 0029). Built
//! once per imported content and state of the designations, and shared.
//!
//! An entry keeps the record, and reads texts, links,
//! pins and facts from it when a tool asks.
//!
//! The word index is a map in memory. It only says which entries hold a word: it ranks nothing. A word in the title counts 3, anywhere else 1, and equal scores come in the order of
//! the IDs (`search` in tools.rs).
use super::related_records::{RelatedIndex, RelatedView, Retired};
use crate::checker::loader::read_content;
use crate::{
    autoreview::{DesignationRow, public_designation},
    checker::{
        derive::{FindingOutcome, NodeAssessment, derive_all, derive_finding, derive_graveyard},
        finding_web::{FindingWebIndex, QuestionTasks},
        follow_ups::{DerivedLead, FollowUpPolicy, derive_follow_ups, normalise_text},
        knowledge_web::{BuildAtlasOptions, KnowledgeAtlas, build_knowledge_atlas},
        model::{RecordFile, RepoContent}, policy::Policy, text::{ascii_runs, has_word, tokens},
    },
    context::{App, Ctx}, js, latch::OneMaker, task_catalog::Loose, tasks::{LIVE_LEASE_SQL, MERGED_LEASE_SQL, SlotCounts, derive_ctx, live_state}, window::task_window, util::{Object, Res, numbers, strings},
};
use indexmap::IndexMap;
use parking_lot::Mutex;
use rayon::prelude::*;
use rustc_hash::{FxBuildHasher, FxHashMap, FxHasher};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    hash::{DefaultHasher, Hash, Hasher},
    path::Path,
    sync::{Arc, OnceLock, atomic::{AtomicU64, Ordering as AtomicOrdering}},
};

/// Kinds the MCP tools filter on. `node` covers the curated graph (SPC, CON, COD, IMP, QST, EXP, PRF, TVS, ADP).
pub const ENTRY_KINDS: [&str; 10] = ["finding", "review", "decision", "lead", "follow-up", "graveyard", "coverage", "task", "node", "pin"];

/// The text fields of a record, in order. "body" is the record's body, the others are front matter.
type Fields = &'static [&'static str];

#[derive(Clone)]
pub struct Entry {
    pub id: String,
    /// One of ENTRY_KINDS.
    pub kind: &'static str,
    /// Record `type` (spec-section, concept, ...) or the kind for derived entries.
    pub typ: String,
    pub path: Option<String>,
    pub baseline: Option<String>,
    /// Derived state (finding outcome, lead state, follow-up state, task state at import, review verdict).
    pub state: Option<String>,
    pub severity: Option<String>,
    pub created: String,
    pub updated: String,
    pub authors: Vec<i64>,
    pub targets: Vec<String>,
    /// Maintainer-gated text (baseline pins, maintainer-scoped tasks): returned as is.
    pub trusted: bool,
    record: Arc<RecordFile>,
    fields: Fields,
    facts: Facts,
}

/// Where the structured, non-prose fields of an entry come from (`facts`), which are safe to return as is.
#[derive(Clone)]
enum Facts {
    /// The place in `repo.findings`.
    Finding(usize),
    /// The place in `Corpus::follow_ups`.
    FollowUp(usize),
    Record,
    Given(Object),
}

fn objects(v: Option<&Value>) -> impl Iterator<Item = &Value> {
    v.and_then(Value::as_array).into_iter().flatten().filter(|x| x.is_object() || x.is_array())
}

impl Entry {
    /// From the whole form, as the tests of views.ts pass one.
    pub fn from_json(v: &Value) -> Entry {
        let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        let mut data = v.get("text").and_then(Value::as_object).cloned().unwrap_or_default();
        let body = data.shift_remove("body").and_then(|b| b.as_str().map(str::to_owned)).unwrap_or_default();
        data.extend(["links", "pins"].into_iter().filter_map(|k| Some((k.to_owned(), v.get(k)?.clone()))));
        Entry {
            id: text("id").unwrap_or_default(), kind: ENTRY_KINDS.into_iter().find(|k| v["kind"] == **k).unwrap_or("node"), typ: text("type").unwrap_or_default(), path: text("path"),
            baseline: text("baseline"), state: text("state"), severity: text("severity"), created: text("created").unwrap_or_default(), updated: text("updated").unwrap_or_default(),
            authors: numbers(v.get("authors")), targets: strings(v.get("targets")), trusted: v["trusted"] == true,
            record: Arc::new(RecordFile { path: String::new(), data: data.into(), body }),
            fields: &["title", "summary", "claim", "narrower_claim", "reason", "hypothesis", "question", "why", "scope", "deliverable", "role", "body"],
            facts: Facts::Given(v.get("facts").and_then(Value::as_object).cloned().unwrap_or_default()),
        }
    }

    /// One text field; "" when the record has none.
    pub fn text(&self, field: &str) -> &str {
        if field == "body" { &self.record.body } else { self.record.str(field).unwrap_or("") }
    }
    /// Contributor-written text by field name; never returned raw (envelopes, views.rs).
    pub fn texts(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.fields.iter().map(|f| (*f, self.text(f)))
    }
    pub fn title(&self) -> &str {
        self.text("title")
    }
    pub fn links(&self) -> impl Iterator<Item = &Value> {
        objects(self.record.get("links").filter(|_| self.kind != "pin"))
    }
    pub fn pins(&self) -> impl Iterator<Item = &Value> {
        objects(self.record.get("pins").filter(|_| self.kind != "pin"))
    }
    /// A field of the front matter.
    pub fn raw(&self, key: &str) -> Option<&Value> {
        self.record.get(key)
    }
    /// The pinned paths of a baseline pin.
    pub fn pinned_paths(&self) -> impl Iterator<Item = &String> {
        self.record.get("paths").and_then(Value::as_object).into_iter().flat_map(|p| p.keys())
    }
    /// `facts.lane` of a baseline pin.
    pub fn lane(&self) -> Option<&str> {
        (self.kind == "pin").then(|| self.record.str("lane").unwrap_or("spec"))
    }
    /// `facts.subject`, when it is a text.
    pub fn subject(&self) -> Option<&str> {
        match &self.facts {
            Facts::Given(facts) => facts.get("subject")?.as_str(),
            _ if matches!(self.kind, "review" | "decision" | "graveyard") => self.record.str("subject"),
            _ => None,
        }
    }
    /// `facts.derived`: a null result that no record names, made from a decided finding.
    pub fn is_derived(&self) -> bool {
        matches!(&self.facts, Facts::Given(facts) if facts.get("derived") == Some(&Value::Bool(true)))
    }
    /// Whether a link points at the ID.
    pub fn links_to(&self, id: &str) -> bool {
        self.links().any(|l| target_of(l) == id)
    }
}

pub fn target_of(link: &Value) -> &str {
    link.get("target").and_then(Value::as_str).unwrap_or("")
}
pub fn pin_of(pin: &Value) -> &str {
    pin.get("pin").and_then(Value::as_str).unwrap_or("")
}

/// `baseline/R<n>/spec-versions.json`, by baseline.
type SpecVersions = HashMap<String, Value>;

/// What an import decides. Kept with the content.
struct StaticCorpus {
    entries: Vec<Entry>,
    index: FxHashMap<String, u32>,
    /// Lowercased ID -> static entry index for O(1) case-insensitive exact-ID lookup.
    lower_index: FxHashMap<String, u32>,
    /// Rare case-insensitive ID collisions (if two distinct IDs differ only by case).
    lower_dups: Vec<(String, u32)>,
    /// target/link-target ID -> entries pointing at it (links, targets, subject).
    incoming: IndexMap<String, Vec<u32>, FxBuildHasher>,
    follow_ups: Vec<DerivedLead>,
    /// `points.follow_up_credit` when the content was read.
    asker_credit: Value,
    baselines: Vec<String>,
    spec_versions: SpecVersions,
    last_updated: String,
    words: OnceLock<WordIndex>,
    duplicates: OnceLock<DupIndex>,
    related: OnceLock<RelatedIndex>,
    /// Who makes the two above, and what `Corpus::derived_related` holds.
    maker: OneMaker,
}

pub struct Corpus {
    base: Arc<StaticCorpus>,
    /// States and severities now, by place in the static entries.
    live: Vec<(Option<String>, Option<String>)>,
    /// Null results derived from decided findings; their places follow the static entries.
    derived: Vec<Entry>,
    derived_index: HashMap<String, u32>,
    derived_lower_index: HashMap<String, u32>,
    derived_incoming: IndexMap<String, Vec<u32>>,
    pub outcomes: IndexMap<String, FindingOutcome>,
    follow_up_tasks: HashMap<String, (String, String)>,
    live_task_states: Arc<HashMap<String, String>>,
    node_statuses: Arc<Object>,
    assessments: Arc<HashMap<String, NodeAssessment>>,
    designations: HashMap<String, DesignationRow>,
    repo: Option<Arc<RepoContent>>,
    pub atlas: Arc<KnowledgeAtlas>,
    finding_web: Arc<OnceLock<Arc<FindingWebIndex>>>,
    atlas_built_at_ms: i64,
    pub baseline_current: String,
    pub built_at: String,
    /// The same indexes of `derived`, and what the retired tasks count for in the static one.
    derived_related: OnceLock<(DupIndex, RelatedIndex, Retired)>,
}

/// An entry with its state and severity now.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub entry: &'a Entry,
    pub state: Option<&'a str>,
    pub severity: Option<&'a str>,
}

impl std::ops::Deref for Live<'_> {
    type Target = Entry;
    fn deref(&self) -> &Entry {
        self.entry
    }
}

impl Corpus {
    fn at(&self, i: u32) -> Live<'_> {
        match self.base.entries.get(i as usize) {
            Some(entry) => Live { entry, state: self.live[i as usize].0.as_deref(), severity: self.live[i as usize].1.as_deref() },
            None => {
                let entry = &self.derived[i as usize - self.base.entries.len()];
                Live { entry, state: entry.state.as_deref(), severity: entry.severity.as_deref() }
            }
        }
    }
    fn place(&self, id: &str) -> Option<u32> {
        self.base.index.get(id).or_else(|| self.derived_index.get(id)).copied()
    }
    pub fn get(&self, id: &str) -> Option<Live<'_>> {
        self.place(id).map(|i| self.at(i))
    }
    /// O(1) case-insensitive exact-ID lookup across static and derived entries.
    pub fn get_case_insensitive(&self, id: &str) -> Option<Live<'_>> {
        if let Some(e) = self.get(id) {
            return Some(e);
        }
        let lower = id.to_lowercase();
        self.base.lower_index.get(&lower).or_else(|| self.derived_lower_index.get(&lower)).copied().map(|i| self.at(i))
    }
    /// Lazily-built inverted index for `finding_web`, shared across requests and incremental patches that reuse `atlas`.
    pub fn finding_web_index(&self) -> Arc<FindingWebIndex> {
        self.finding_web.get_or_init(|| Arc::new(FindingWebIndex::build(&self.atlas))).clone()
    }
    /// Identity pointer of the underlying `KnowledgeAtlas` (useful for verifying atlas reuse across incremental patches).
    pub fn atlas_ptr(&self) -> *const KnowledgeAtlas {
        Arc::as_ptr(&self.atlas)
    }
    pub fn has(&self, id: &str) -> bool {
        self.place(id).is_some()
    }
    pub fn len(&self) -> usize {
        self.base.entries.len() + self.derived.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn entries(&self) -> impl Iterator<Item = Live<'_>> {
        (0..self.len() as u32).map(|i| self.at(i))
    }
    /// The entries that point at an ID.
    pub fn related(&self, id: &str) -> impl Iterator<Item = Live<'_>> {
        self.base.incoming.get(id).into_iter().chain(self.derived_incoming.get(id)).flatten().map(|i| self.at(*i))
    }
    pub fn follow_ups(&self) -> &[DerivedLead] {
        &self.base.follow_ups
    }
    pub fn baselines(&self) -> &[String] {
        &self.base.baselines
    }
    pub fn spec_versions(&self, baseline: &str) -> Option<&Value> {
        self.base.spec_versions.get(baseline)
    }
    pub fn last_updated(&self) -> &str {
        &self.base.last_updated
    }

    /// Extra structured, non-prose fields safe to return as is (enums, IDs, numbers).
    pub fn facts(&self, e: &Entry) -> Res<Object> {
        let mut out = Object::new();
        let mut put = |k: &str, v: Value| drop(out.insert(k.to_owned(), v));
        // `undefined` writes no key; `x ?? null` writes null.
        let raw = |k: &str| e.record.get(k).cloned();
        let or_null = |k: &str| raw(k).unwrap_or(Value::Null);
        let lease = || e.record.str("lease").filter(|l| !l.is_empty()).map_or(Value::Null, Value::from);
        let given = |put: &mut dyn FnMut(&str, Value), keys: &[(&str, &str)]| keys.iter().for_each(|(name, k)| if let Some(v) = raw(k) { put(name, v) });
        match (&e.facts, e.kind) {
            (Facts::Given(facts), _) => return Ok(facts.clone()),
            (Facts::Finding(i), _) => {
                let b = &self.repo.as_ref().expect("a finding has content").findings[*i];
                let o = self.outcomes.get(&e.id);
                let claimed = e.record.str("claimed_severity");
                given(&mut put, &[("finding_type", "finding_type"), ("claimed_severity", "claimed_severity")]);
                put("verified_severity", json!(o.and_then(|o| o.verified_severity.as_ref())));
                given(&mut put, &[("task", "task")]);
                put("lease", lease());
                put("review_round", o.map_or(1, |o| o.review_round).into());
                put("reviews", b.reviews.iter().map(|r| or_null_of(r, "id")).collect());
                put("decisions", b.decisions.iter().map(|r| or_null_of(r, "id")).collect());
                put("evidence", json!(b.evidence));
                put("withdrawn", b.withdrawal.is_some().into());
                put("duplicate_of", json!(o.and_then(|o| o.duplicate_of.as_ref())));
                put("designation", self.designation(&e.id, claimed)?);
            }
            (Facts::FollowUp(i), _) => {
                let f = &self.base.follow_ups[*i];
                put("source", f.source.as_str().into());
                put("suggested_kind", f.suggested_kind.as_str().into());
                put("promoted_to", json!(f.promoted_to));
                put("points", 0.into());
                put("task", self.follow_up_tasks.get(&f.id).map_or(Value::Null, |(id, state)| json!({ "id": id, "state": state })));
                put("asker_credit_centipoints", self.base.asker_credit.clone());
            }
            (_, "review") => {
                given(&mut put, &[("subject", "subject"), ("verdict", "verdict"), ("reproduction", "reproduction"), ("review_round", "review_round")]);
                put("duplicate_of", or_null("duplicate_of"));
            }
            (_, "decision") => given(&mut put, &[("subject", "subject"), ("decision_kind", "kind"), ("outcome", "outcome")]),
            (_, "lead") => {
                given(&mut put, &[("suggested_kind", "suggested_kind")]);
                for k in ["resulting_tasks", "resulting_findings", "from_follow_ups"] {
                    put(k, json!(e.record.strings(k)));
                }
            }
            (_, "graveyard") => {
                given(&mut put, &[("graveyard_kind", "kind"), ("reason_code", "reason_code"), ("subject", "subject")]);
                put("task", e.record.str("task").filter(|t| !t.is_empty()).map_or(Value::Null, Value::from));
                put("lease", lease());
            }
            (_, "coverage") => {
                given(&mut put, &[("task", "task"), ("lease", "lease")]);
                put("findings", json!(e.record.strings("findings")));
            }
            (_, "task") => {
                given(&mut put, &[
                    ("task_kind", "kind"), ("min_tier", "min_tier"), ("skill_track", "skill_track"), ("slots", "slots"), ("priority", "priority"), ("source", "source"),
                    ("points_basis", "points_basis"),
                ]);
                put("parent", or_null("parent"));
            }
            (_, "pin") => {
                given(&mut put, &[("key", "key")]);
                put("lane", e.lane().into());
                given(&mut put, &[("repo", "repo")]);
                put("branch", or_null("branch"));
                given(&mut put, &[("commit", "commit"), ("object_format", "object_format")]);
                put("first_party", (raw("first_party") == Some(Value::Bool(true))).into());
                put("upstream_pr", or_null("upstream_pr"));
                put("upstream_state", or_null("upstream_state"));
                given(&mut put, &[("license", "license"), ("family", "family")]);
                put("tier", or_null("tier"));
                put("paths", e.pinned_paths().map(String::as_str).collect());
                put("unverified", raw("unverified").filter(|v| !v.is_null()).unwrap_or_else(|| json!([])));
            }
            _ => put("designation", self.designation(&e.id, None)?),
        }
        Ok(out)
    }

    /// `facts.withdrawn` of a finding.
    pub fn is_withdrawn(&self, e: &Entry) -> bool {
        matches!(e.facts, Facts::Finding(i) if self.repo.as_ref().is_some_and(|r| r.findings[i].withdrawal.is_some()))
    }

    fn designation(&self, id: &str, claimed_severity: Option<&str>) -> Res<Value> {
        self.designations.get(id).map_or(Ok(Value::Null), |r| public_designation(r, claimed_severity, false))
    }

    // ---- search ---------------------------------------------------------------------------------------------------

    /// What the first search would build, while the others wait for the corpus anyway.
    fn warm(&self) {
        self.base.words.get_or_init(|| WordIndex::build(&self.base.entries));
    }

    /// `score` for every entry that scores above zero: 1000 for the entry with the ID `raw`; otherwise, for each of the first
    /// 16 words of the query, 3 when the title holds it and 1 when another text or the ID does.
    pub fn scores(&self, words: &[String], raw: &str) -> Vec<(u32, Live<'_>)> {
        let words = &words[..words.len().min(MAX_QUERY_TOKENS)];
        let index = || self.base.words.get_or_init(|| WordIndex::build(&self.base.entries));
        let mut score = vec![0u32; self.len()];
        for w in words {
            if w.is_empty() {
                continue;
            }
            let from = if is_ascii_alnum(w) {
                if let Some((title, any)) = index().get(w) {
                    any.iter().for_each(|i| score[*i as usize] += 1);
                    title.iter().for_each(|i| score[*i as usize] += 2);
                }
                self.base.entries.len()
            } else {
                let mut parts: Vec<&[u8]> = Vec::new();
                ascii_runs(w, |r| parts.push(r));
                if parts.is_empty() {
                    // Purely non-ASCII token (no ASCII alphanumeric anchor): fall back to full scan.
                    0
                } else {
                    let idx = index();
                    let exact = is_ascii_ident(w).then(|| idx.get(w)).flatten();
                    if let Some((exact_title, exact_any)) = exact {
                        exact_any.iter().for_each(|i| score[*i as usize] += 1);
                        exact_title.iter().for_each(|i| score[*i as usize] += 2);
                    }
                    // Every entry matching `has_word(_, w)` MUST contain every maximal `[a-z0-9]` run in `w`.
                    // Intersect the parts' posting lists so compound/hyphenated/underscored queries stay O(min posting list).
                    let part_postings: Option<Vec<&(Vec<u32>, Vec<u32>)>> = parts.iter().map(|p| idx.get_bytes(p)).collect();
                    if let Some(part_postings) = part_postings {
                        let any_lists: Vec<&[u32]> = part_postings.iter().map(|(_, any)| any.as_slice()).collect();
                        let candidates = intersect_sorted(&any_lists);
                        let (exact_title, exact_any) = exact.map_or((&[][..], &[][..]), |(t, a)| (t.as_slice(), a.as_slice()));
                        for entry_idx in candidates {
                            if exact_title.binary_search(&entry_idx).is_ok() {
                                continue;
                            }
                            if exact_any.binary_search(&entry_idx).is_ok() {
                                // Already got +1 from exact_any; only check if `w` also appears as a sub-identifier in title.
                                if part_postings.iter().all(|(t, _)| t.binary_search(&entry_idx).is_ok())
                                    && has_word(&self.base.entries[entry_idx as usize].title().to_lowercase(), w)
                                {
                                    score[entry_idx as usize] += 2;
                                }
                                continue;
                            }
                            score[entry_idx as usize] += self.base.entries[entry_idx as usize].score_word(w);
                        }
                    }
                    self.base.entries.len()
                }
            };
            if from < self.len() {
                let found: Vec<u32> = (from as u32..self.len() as u32).into_par_iter().map(|i| self.at(i).entry.score_word(w)).collect();
                score[from..].iter_mut().zip(found).for_each(|(s, f)| *s += f);
            }
        }
        if !raw.is_empty() {
            let raw_lower = raw.to_lowercase();
            if let Some(&i) = self.base.lower_index.get(&raw_lower) {
                score[i as usize] = 1000;
            }
            for (k, i) in &self.base.lower_dups {
                if *k == raw_lower {
                    score[*i as usize] = 1000;
                }
            }
            if let Some(&i) = self.derived_lower_index.get(&raw_lower) {
                score[i as usize] = 1000;
            }
        }
        score.into_iter().enumerate().filter(|(_, s)| *s > 0).map(|(i, s)| (s, self.at(i as u32))).collect()
    }

    /// `duplicate_check`: every compared entry that shares a word of three characters or the whole text with one of the drafts,
    /// with its highest similarity and whether it is a duplicate.
    pub fn similar(&self, drafts: &[Prepared], p: &FollowUpPolicy) -> Vec<(Live<'_>, f64, bool)> {
        let index = self.base.duplicates.get_or_init(|| DupIndex::build(&self.base.entries));
        let mut out = index.similar(drafts, p);
        out.extend(DupIndex::build(&self.derived).similar(drafts, p).into_iter().map(|(i, best, dup)| (i + self.base.entries.len() as u32, best, dup)));
        out.into_iter().map(|(i, best, dup)| (self.at(i), best, dup)).filter(|(e, ..)| !(e.kind == "task" && e.state == Some("retired"))).collect()
    }

    /// Makes what `similar` and `related_index` keep. Called before them, so that the others wait for it outside.
    pub fn index_duplicates(&self, ctx: &Ctx) -> Res {
        let kept = || (self.base.duplicates.get().is_some() && self.base.related.get().is_some() && self.derived_related.get().is_some()).then_some(());
        self.base.maker.get(ctx, "duplicates", kept, || { self.related_index(); Ok(()) })
    }

    /// What `rank_related_records` reads (related_records.rs): the static entries and the derived ones.
    pub(super) fn related_index(&self) -> RelatedView<'_> {
        let words = self.base.duplicates.get_or_init(|| DupIndex::build(&self.base.entries));
        let related = self.base.related.get_or_init(|| RelatedIndex::build(&self.base.entries));
        let (derived_words, derived, retired) = self.derived_related.get_or_init(|| {
            let gone = self.base.entries.iter().enumerate().filter(|(i, e)| e.kind == "task" && self.live[*i].0.as_deref() == Some("retired"));
            (DupIndex::build(&self.derived), RelatedIndex::build(&self.derived), Retired::of(gone.map(|(i, e)| (i as u32, e))))
        });
        RelatedView { segments: [(words, related, 0), (derived_words, derived, self.base.entries.len() as u32)], retired }
    }
    pub(super) fn entry_at(&self, i: u32) -> Live<'_> {
        self.at(i)
    }

    /// target/link-target ID and the IDs of the entries pointing at it.
    pub fn incoming(&self) -> impl Iterator<Item = (&str, Vec<&str>)> {
        let new = self.derived_incoming.keys().filter(|id| !self.base.incoming.contains_key(*id));
        self.base.incoming.keys().chain(new).map(|id| (id.as_str(), self.related(id).map(|e| e.entry.id.as_str()).collect()))
    }
}

fn or_null_of(r: &RecordFile, key: &str) -> Value {
    r.get(key).cloned().unwrap_or(Value::Null)
}

// ---- building -----------------------------------------------------------------------------------------------------

/// Monotonic per-App counter bumped on designation mutations.
#[derive(Default)]
struct DesignationGeneration(AtomicU64);

/// Increment the per-App monotonic designation generation counter (O(1), lock-free).
pub fn bump_designation_generation(app: &App) -> u64 {
    app.state.get(DesignationGeneration::default).0.fetch_add(1, AtomicOrdering::AcqRel) + 1
}

/// Read the current per-App monotonic designation generation counter.
pub fn designation_generation(app: &App) -> u64 {
    app.state.get(DesignationGeneration::default).0.load(AtomicOrdering::Acquire)
}

/// Lightweight O(1) stamp of designations state without full-row materialization, sorting, or SHA-256 hashing (ADR 0035).
#[derive(Clone, PartialEq, Eq, Debug)]
struct DesignationVersion {
    generation: u64,
    audit_seq: i64,
    count: i64,
    latest: String,
    checksum: i64,
}

fn designation_version(ctx: &Ctx) -> Res<DesignationVersion> {
    let generation = designation_generation(&ctx.app);
    // Four O(log N) covering-index rightmost seeks on `audit_op_seq`.
    let audit_seq = ctx.db.get::<i64>(
        "SELECT MAX(s) FROM (
            SELECT COALESCE(MAX(seq), 0) AS s FROM audit WHERE op = 'auto-review.designate'
            UNION ALL SELECT COALESCE(MAX(seq), 0) FROM audit WHERE op = 'auto-review.confirm'
            UNION ALL SELECT COALESCE(MAX(seq), 0) FROM audit WHERE op = 'auto-review.prover-verified'
            UNION ALL SELECT COALESCE(MAX(seq), 0) FROM audit WHERE op = 'auto-review.clear'
        )",
        [],
    )?.unwrap_or(0);
    // Single SQLite-side aggregate (no ORDER BY, no per-row Rust allocations, no SHA-256) so direct SQL writes
    // outside audit (e.g. replay/unit tests) are still detected deterministically.
    let (count, latest, checksum) = ctx.db.get::<(i64, String, i64)>(
        "SELECT COUNT(*),
            COALESCE(MAX(COALESCE(confirmed_at, prover_verified_at, at)), ''),
            COALESCE(SUM(
                LENGTH(object) * 31
                + LENGTH(verdict) * 7
                + COALESCE(UNICODE(verdict), 0) * 13
                + COALESCE(UNICODE(SUBSTR(verdict, 2, 1)), 0) * 17
                + COALESCE(UNICODE(effect), 0) * 5
                + COALESCE(UNICODE(severity), 0) * 3
                + COALESCE(LENGTH(confirmed_at), 0) * 19
                + COALESCE(LENGTH(prover_verified_at), 0) * 23
            ), 0)
         FROM designations",
        [],
    )?.unwrap_or((0, String::new(), 0));
    Ok(DesignationVersion { generation, audit_seq, count, latest, checksum })
}

/// Maximum number of changed finding designations patched incrementally before falling back to a full rebuild.
const MAX_INCREMENTAL_PATCH: usize = 32;
/// Minimum corpus size above which `build_knowledge_atlas` rebuilds are debounced across single auto-review completions.
/// Smaller corpora (such as unit and replay fixtures) rebuild the atlas immediately when a finding outcome changes.
const ATLAS_DEBOUNCE_MIN_ENTRIES: usize = 500;
/// Debounce window (ms) for coalescing `build_knowledge_atlas` rebuilds during rapid auto-review completions.
const ATLAS_REBUILD_DEBOUNCE_MS: i64 = 30_000;

/// The last corpus, with the content and designations it was built from. Requests at the same time share one build.
#[derive(Default)]
struct Cache {
    last: Mutex<Option<(Arc<RepoContent>, DesignationVersion, Arc<Corpus>)>>,
    maker: OneMaker,
}

/// Return the lazily-built `FindingWebIndex` if `atlas` belongs to the currently cached `Corpus`.
pub(crate) fn cached_finding_web_index(ctx: &Ctx, atlas: &KnowledgeAtlas) -> Option<Arc<FindingWebIndex>> {
    let cache = ctx.app.state.peek::<Cache>()?;
    let c = cache.last.lock().as_ref().filter(|(_, _, c)| std::ptr::eq(Arc::as_ptr(&c.atlas), atlas as *const KnowledgeAtlas)).map(|(_, _, c)| c.clone())?;
    Some(c.finding_web_index())
}

pub fn corpus(ctx: &Ctx) -> Res<Arc<Corpus>> {
    let Some(repo) = &ctx.repo else { return build(ctx, None).map(Arc::new) };
    let version = designation_version(ctx)?;
    let cache = ctx.app.state.get(Cache::default);
    let last = || cache.last.lock().as_ref().filter(|(r, v, _)| Arc::ptr_eq(r, repo) && *v == version).map(|k| k.2.clone());
    cache.maker.get(ctx, "corpus", last, || {
        let prev = cache.last.lock().as_ref().filter(|(r, _, _)| Arc::ptr_eq(r, repo)).map(|(_, _, c)| c.clone());
        let c = if let Some(prev) = prev {
            match try_patch_corpus(ctx, repo, &prev)? {
                PatchOutcome::Unchanged => prev,
                PatchOutcome::Patched(patched) => Arc::new(*patched),
                PatchOutcome::FullRebuild => {
                    let c = Arc::new(build(ctx, Some(repo))?);
                    c.warm();
                    c
                }
            }
        } else {
            let c = Arc::new(build(ctx, Some(repo))?);
            c.warm();
            c
        };
        *cache.last.lock() = Some((repo.clone(), version.clone(), c.clone()));
        Ok(c)
    })
}

enum PatchOutcome {
    Unchanged,
    Patched(Box<Corpus>),
    FullRebuild,
}

fn designation_row_eq(a: &DesignationRow, b: &DesignationRow) -> bool {
    a.object == b.object
        && a.kind == b.kind
        && a.job == b.job
        && a.content_hash == b.content_hash
        && a.verdict == b.verdict
        && a.severity == b.severity
        && a.confidence.to_bits() == b.confidence.to_bits()
        && a.duplicate_of == b.duplicate_of
        && a.citations == b.citations
        && a.reasoning == b.reasoning
        && a.model == b.model
        && a.cost_micros.to_bits() == b.cost_micros.to_bits()
        && a.effect == b.effect
        && a.confirmed_by == b.confirmed_by
        && a.confirmed_at == b.confirmed_at
        && a.at == b.at
        && a.proof_related == b.proof_related
        && a.prover_verified_by == b.prover_verified_by
        && a.prover_verified_at == b.prover_verified_at
        && a.prover_evidence == b.prover_evidence
        && a.finding_hash == b.finding_hash
}

fn is_derived_graveyard_state(state: &str) -> bool {
    matches!(state, "withdrawn" | "refuted" | "duplicate")
}

/// Incrementally patch finding outcomes when only a small batch of finding designations changed,
/// avoiding full 123k-record `derive_all` and debouncing `build_knowledge_atlas` rebuilds.
fn try_patch_corpus(ctx: &Ctx, repo: &Arc<RepoContent>, prev: &Arc<Corpus>) -> Res<PatchOutcome> {
    let designations: HashMap<String, DesignationRow> = ctx.db.all::<DesignationRow>("SELECT * FROM designations", [])?.into_iter().map(|r| (r.object.clone(), r)).collect();
    let mut changed: Vec<String> = Vec::new();
    for (id, row) in &designations {
        if prev.designations.get(id).is_none_or(|old| !designation_row_eq(old, row)) {
            changed.push(id.clone());
        }
    }
    for id in prev.designations.keys() {
        if !designations.contains_key(id) {
            changed.push(id.clone());
        }
    }
    if changed.is_empty() {
        return Ok(PatchOutcome::Unchanged);
    }
    if changed.len() > MAX_INCREMENTAL_PATCH {
        return Ok(PatchOutcome::FullRebuild);
    }
    // Only finding designations can be patched without recomputing node supersessions.
    let mut finding_targets: Vec<(String, usize, usize)> = Vec::with_capacity(changed.len());
    for id in changed {
        let Some(&entry_idx) = prev.base.index.get(&id) else {
            return Ok(PatchOutcome::FullRebuild);
        };
        let Facts::Finding(finding_idx) = prev.base.entries[entry_idx as usize].facts else {
            return Ok(PatchOutcome::FullRebuild);
        };
        finding_targets.push((id, entry_idx as usize, finding_idx));
    }

    let assessment = derive_ctx(ctx, Some(repo))?;
    let mut live = prev.live.clone();
    let mut outcomes = prev.outcomes.clone();
    let mut outcome_impacted = false;
    let mut derived_impacted = false;

    for (id, entry_idx, finding_idx) in finding_targets {
        let new_outcome = derive_finding(&repo.findings[finding_idx], &assessment)?;
        if let Some(old) = prev.outcomes.get(&id) {
            if old.state != new_outcome.state
                || old.verified_severity != new_outcome.verified_severity
                || old.duplicate_of != new_outcome.duplicate_of
                || old.review_round != new_outcome.review_round
                || old.reviews.len() != new_outcome.reviews.len()
            {
                outcome_impacted = true;
            }
            if is_derived_graveyard_state(&old.state) || is_derived_graveyard_state(&new_outcome.state) {
                if old.state != new_outcome.state || old.duplicate_of != new_outcome.duplicate_of {
                    derived_impacted = true;
                }
            }
        } else {
            outcome_impacted = true;
            if is_derived_graveyard_state(&new_outcome.state) {
                derived_impacted = true;
            }
        }
        live[entry_idx].0 = Some(new_outcome.state.clone());
        live[entry_idx].1 = new_outcome.verified_severity.clone().or_else(|| prev.base.entries[entry_idx].severity.clone());
        outcomes.insert(id, new_outcome);
    }

    let (derived, derived_index, derived_lower_index, derived_incoming) = if derived_impacted {
        let outcomes_vec: Vec<FindingOutcome> = outcomes.values().cloned().collect();
        let graveyard = derive_graveyard(repo, &outcomes_vec, &[])?;
        build_derived_entries(&prev.base, &graveyard)
    } else {
        (prev.derived.clone(), prev.derived_index.clone(), prev.derived_lower_index.clone(), prev.derived_incoming.clone())
    };

    let now_ms = ctx.now();
    let debounce_atlas = prev.base.entries.len() >= ATLAS_DEBOUNCE_MIN_ENTRIES
        && now_ms.saturating_sub(prev.atlas_built_at_ms) < ATLAS_REBUILD_DEBOUNCE_MS;
    let (atlas, finding_web, atlas_built_at_ms) = if !outcome_impacted || debounce_atlas {
        (prev.atlas.clone(), prev.finding_web.clone(), prev.atlas_built_at_ms)
    } else {
        let outcomes_vec: Vec<FindingOutcome> = outcomes.values().cloned().collect();
        let atlas = Arc::new(build_knowledge_atlas(repo, BuildAtlasOptions {
            policy: Some(ctx.policy.clone()),
            outcomes: Some(&outcomes_vec),
            node_statuses: Some(&prev.node_statuses),
            follow_ups: Some(&prev.base.follow_ups),
            dctx: Some(&assessment),
            assessments: Some(&prev.assessments),
            live_task_states: Some(&prev.live_task_states),
            ..Default::default()
        })?);
        (atlas, Arc::new(OnceLock::new()), now_ms)
    };

    Ok(PatchOutcome::Patched(Box::new(Corpus {
        base: prev.base.clone(),
        live,
        derived,
        derived_index,
        derived_lower_index,
        derived_incoming,
        outcomes,
        follow_up_tasks: prev.follow_up_tasks.clone(),
        live_task_states: prev.live_task_states.clone(),
        node_statuses: prev.node_statuses.clone(),
        assessments: prev.assessments.clone(),
        designations,
        repo: Some(repo.clone()),
        atlas,
        finding_web,
        atlas_built_at_ms,
        baseline_current: prev.baseline_current.clone(),
        built_at: ctx.now_iso(),
        derived_related: OnceLock::new(),
    })))
}

/// Resolve only the tasks touching a finding web's anchors. Lease state can change between imports, so keep this projection
/// out of the cached corpus.
pub fn question_tasks(ctx: &Ctx, ids: &[&str]) -> Res<QuestionTasks> {
    let of = |prefix: &str| js::stringify(&json!(ids.iter().filter(|id| id.starts_with(prefix)).collect::<Vec<_>>()));
    let window = task_window(ctx).enabled;
    let rows = ctx.db.all::<(String, String, String, Loose, i64, i64, i64, i64)>(&format!(
        "SELECT m.*, COUNT(*) FILTER (WHERE {LIVE_LEASE_SQL}) AS active,
        COUNT(*) FILTER (WHERE l.state = 'fulfilled') AS fulfilled,
        COUNT(*) FILTER (WHERE {MERGED_LEASE_SQL}) AS merged
      FROM (
        SELECT id AS key, id, base_state, slots, backlog FROM tasks
          WHERE synthetic = 0 AND id IN (SELECT value FROM json_each(?))
        UNION ALL
        SELECT subject AS key, id, base_state, slots, backlog FROM tasks
          WHERE synthetic = 1 AND kind = 'lead-research' AND subject_round = 1
            AND subject IN (SELECT value FROM json_each(?))
      ) m CROSS JOIN (SELECT ? AS now) clock
      LEFT JOIN leases l ON l.task = m.id AND l.state IN ('active', 'fulfilled') AND m.base_state = 'open'
      GROUP BY m.id"), [of("TASK-"), of("LEAD-auto-"), ctx.now_iso()])?;
    rows.into_iter().map(|(key, id, base, slots, backlog, active, fulfilled, merged)| {
        let waiting = window && backlog == 1 && base == "open";
        let state = if waiting { "backlog".to_owned() } else { live_state(ctx, &id, &base, slots.slots(), Some(SlotCounts { active, fulfilled }), Some(merged))? };
        Ok((key, (id, state)))
    }).collect()
}

/// `mk` with `common(d)`.
fn entry(r: &Arc<RecordFile>, kind: &'static str, fields: Fields) -> Entry {
    let text = |k: &str| r.str(k).unwrap_or("").to_owned();
    let created = text("created");
    Entry {
        id: js::string_of(r.get("id")), kind, typ: kind.to_owned(), path: Some(r.path.clone()), baseline: r.str("baseline").map(str::to_owned), state: None, severity: None,
        updated: Some(text("updated")).filter(|u| !u.is_empty()).unwrap_or_else(|| created.clone()), created, authors: r.authors(), targets: r.strings("targets"), trusted: false,
        record: r.clone(), fields, facts: Facts::Record,
    }
}

fn filled(s: Option<&str>) -> Option<String> {
    s.filter(|s| !s.is_empty()).map(str::to_owned)
}

/// `[str(d.subject), ...strs(d.targets)].filter(Boolean)`.
fn with_subject(r: &RecordFile) -> Vec<String> {
    r.str("subject").map(str::to_owned).into_iter().chain(r.strings("targets")).filter(|t| !t.is_empty()).collect()
}

fn review(r: &Arc<RecordFile>) -> Entry {
    Entry {
        targets: with_subject(r), state: filled(r.str("verdict")), severity: r.data.pointer("/severity_assessment/level").and_then(Value::as_str).map(str::to_owned),
        ..entry(r, "review", &["title", "summary", "narrower_claim", "body"])
    }
}

fn decision(r: &Arc<RecordFile>) -> Entry {
    Entry {
        targets: filled(r.str("subject")).into_iter().collect(), state: filled(r.str("outcome")), severity: filled(r.str("verified_severity")),
        ..entry(r, "decision", &["title", "summary", "reason", "body"])
    }
}

fn static_entries(repo: &RepoContent, follow_ups: &[DerivedLead]) -> Vec<Entry> {
    let mut out: Vec<Entry> = vec![];
    for (i, b) in repo.findings.iter().enumerate() {
        out.push(Entry {
            state: Some("intake".into()), severity: Some(b.finding.str("claimed_severity").unwrap_or("").to_owned()), facts: Facts::Finding(i),
            ..entry(&b.finding, "finding", &["title", "summary", "claim", "body"])
        });
        out.extend(b.reviews.iter().map(review));
        out.extend(b.decisions.iter().map(decision));
    }
    out.extend(repo.reviews.iter().map(review));
    out.extend(repo.decisions.iter().map(decision));
    out.extend(repo.leads.iter().map(|l| Entry { state: filled(l.str("state")), ..entry(l, "lead", &["title", "summary", "hypothesis", "body"]) }));
    out.extend(follow_ups.iter().enumerate().map(|(i, f)| {
        let data = json!({ "title": f.title, "question": f.question, "why": f.why, "links": [{ "type": "derived-from", "target": f.source }] });
        Entry {
            id: f.id.clone(), kind: "follow-up", typ: "follow-up".into(), path: Some(f.source_path.clone()), baseline: None, state: Some(f.state.clone()), severity: f.severity_guess.clone(),
            created: f.created.clone(), updated: f.created.clone(), authors: f.credited.clone(), targets: f.targets.clone(), trusted: false,
            record: Arc::new(RecordFile { path: String::new(), data, body: String::new() }), fields: &["title", "question", "why"], facts: Facts::FollowUp(i),
        }
    }));
    out.extend(repo.graveyard.iter().map(|g| Entry {
        targets: with_subject(g), state: filled(g.str("kind")), ..entry(g, "graveyard", &["title", "summary", "what_was_tried", "where_it_broke", "reusable_parts", "body"])
    }));
    out.extend(repo.coverage.iter().map(|c| Entry {
        state: Some(if c.strings("findings").is_empty() { "null-result" } else { "produced-findings" }.into()), ..entry(c, "coverage", &["title", "summary", "body"])
    }));
    out.extend(repo.tasks.iter().map(|t| Entry {
        state: Some(if js::truthy(t.get("retired")) { "retired" } else if js::truthy(t.get("paused")) { "paused" } else { "open" }.into()),
        trusted: t.get("scope_author_maintainer") == Some(&Value::Bool(true)), ..entry(t, "task", &["title", "summary", "scope", "deliverable"])
    }));
    out.extend(repo.nodes.iter().map(|n| Entry { typ: filled(n.str("type")).unwrap_or_else(|| "node".into()), ..entry(n, "node", &["title", "summary", "body"]) }));
    out.extend(repo.pins.iter().map(|p| {
        let pinned = p.str("date_pinned").unwrap_or("").to_owned();
        Entry {
            typ: "baseline-pin".into(), created: pinned.clone(), updated: pinned, authors: vec![], targets: vec![], trusted: true, state: Some(p.str("lane").unwrap_or("spec").to_owned()),
            ..entry(p, "pin", &["title", "summary", "role"])
        }
    }));
    let mut seen = HashSet::new();
    out.retain(|e| seen.insert(e.id.clone()));
    out
}

/// `baseline/R<n>` in the checkout, and the spec-version map of each.
fn read_baselines(root: &Path) -> (Vec<String>, SpecVersions) {
    let dir = root.join("baseline");
    let number = |name: &str| name.strip_prefix('R').filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).and_then(|n| n.parse::<f64>().ok());
    let mut names: Vec<String> = std::fs::read_dir(&dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| number(n).is_some()).collect();
    names.sort();
    names.sort_by(|a, b| number(a).partial_cmp(&number(b)).unwrap());
    // A malformed file is left out: validate reports it.
    let versions = names.iter().filter_map(|n| Some((n.clone(), js::parse(&js::from_utf8(&read_content(root, &format!("baseline/{n}/spec-versions.json")).ok()?))?))).collect();
    (names, versions)
}

fn build_static(policy: &Policy, repo: Option<&RepoContent>) -> StaticCorpus {
    let follow_ups = repo.map(derive_follow_ups).unwrap_or_default();
    let entries = repo.map(|r| static_entries(r, &follow_ups)).unwrap_or_default();
    let mut incoming: IndexMap<String, Vec<u32>, FxBuildHasher> = IndexMap::default();
    let mut last_updated = "";
    for (i, e) in entries.iter().enumerate() {
        let i = i as u32;
        for to in e.targets.iter().map(String::as_str).chain(e.links().map(target_of)).chain(e.pins().map(pin_of)).filter(|to| !to.is_empty() && *to != e.id) {
            match incoming.get_mut(to) {
                // A set: an entry that names a target twice is last in the list already.
                Some(l) => if l.last() != Some(&i) { l.push(i) },
                None => drop(incoming.insert(to.to_owned(), vec![i])),
            }
        }
        if js::cmp(&e.updated, last_updated).is_gt() {
            last_updated = &e.updated;
        }
    }
    let (baselines, spec_versions) = repo.map(|r| read_baselines(Path::new(&r.root))).unwrap_or_default();
    let mut lower_index: FxHashMap<String, u32> = FxHashMap::with_capacity_and_hasher(entries.len(), FxBuildHasher);
    let mut lower_dups: Vec<(String, u32)> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let lower = e.id.to_lowercase();
        match lower_index.entry(lower) {
            std::collections::hash_map::Entry::Occupied(taken) => lower_dups.push((taken.key().clone(), i as u32)),
            std::collections::hash_map::Entry::Vacant(free) => {
                free.insert(i as u32);
            }
        }
    }
    StaticCorpus {
        index: entries.iter().enumerate().map(|(i, e)| (e.id.clone(), i as u32)).collect(), lower_index, lower_dups, incoming, last_updated: last_updated.to_owned(), follow_ups,
        asker_credit: js::num(policy.number(&["points", "follow_up_credit"], 0.0)), baselines, spec_versions, words: OnceLock::new(), duplicates: OnceLock::new(), related: OnceLock::new(), maker: OneMaker::default(), entries,
    }
}

fn build_derived_entries(base: &StaticCorpus, graveyard: &[crate::checker::derive::DerivedGraveyardEntry]) -> (Vec<Entry>, HashMap<String, u32>, HashMap<String, u32>, IndexMap<String, Vec<u32>>) {
    let mut derived: Vec<Entry> = vec![];
    let mut derived_index: HashMap<String, u32> = HashMap::new();
    let mut derived_lower_index: HashMap<String, u32> = HashMap::new();
    let mut derived_incoming: IndexMap<String, Vec<u32>> = IndexMap::new();
    for g in graveyard.iter().filter(|g| g.derived) {
        if base.index.contains_key(&g.id) || derived_index.contains_key(&g.id) {
            continue;
        }
        let (i, at) = ((base.entries.len() + derived.len()) as u32, js::slice(&g.at, 0, 10).into_owned());
        derived_index.insert(g.id.clone(), i);
        derived_lower_index.insert(g.id.to_lowercase(), i);
        derived_incoming.entry(g.subject.clone()).or_default().push(i);
        derived.push(Entry {
            id: g.id.clone(), kind: "graveyard", typ: "graveyard".into(), path: None, baseline: None, state: Some(g.kind.clone()), severity: None, created: at.clone(), updated: at,
            authors: g.authors.clone(), targets: vec![g.subject.clone()], trusted: false,
            record: Arc::new(RecordFile { path: String::new(), data: json!({ "summary": g.summary }), body: String::new() }), fields: &["summary"],
            facts: Facts::Given(match json!({ "graveyard_kind": g.kind, "reason_code": g.reason_code, "subject": g.subject, "derived": true }) { Value::Object(o) => o, _ => unreachable!() }),
        });
    }
    (derived, derived_index, derived_lower_index, derived_incoming)
}

/// The static corpus of one content (`staticCache`).
struct StaticCache(Arc<StaticCorpus>);

fn build(ctx: &Ctx, repo: Option<&Arc<RepoContent>>) -> Res<Corpus> {
    let built_at = || ctx.now_iso();
    let now_ms = ctx.now();
    let Some(repo) = repo else {
        let empty = RepoContent { baseline_current: "R0".into(), governance: (*ctx.governance).clone(), ..Default::default() };
        return Ok(Corpus {
            base: Arc::new(build_static(&ctx.policy, None)), live: vec![], derived: vec![], derived_index: HashMap::new(), derived_lower_index: HashMap::new(), derived_incoming: IndexMap::new(), outcomes: IndexMap::new(),
            follow_up_tasks: HashMap::new(), live_task_states: Arc::new(HashMap::new()), node_statuses: Arc::new(Object::new()), assessments: Arc::new(HashMap::new()), designations: HashMap::new(), repo: None,
            atlas: Arc::new(build_knowledge_atlas(&empty, BuildAtlasOptions { policy: Some(ctx.policy.clone()), ..Default::default() })?),
            finding_web: Arc::new(OnceLock::new()), atlas_built_at_ms: now_ms,
            baseline_current: "R0".into(), built_at: built_at(), derived_related: OnceLock::new(),
        });
    };
    let base = repo.memo.get(|| StaticCache(Arc::new(build_static(&ctx.policy, Some(repo))))).0.clone();
    let assessment = derive_ctx(ctx, Some(repo))?;
    let derived_all = derive_all(repo, &assessment, &[])?;
    let outcomes: IndexMap<String, FindingOutcome> = derived_all.findings.iter().map(|o| (o.id.clone(), o.clone())).collect();

    let mut live: Vec<(Option<String>, Option<String>)> = base.entries.iter().map(|e| (e.state.clone(), e.severity.clone())).collect();
    let mut follow_up_tasks = HashMap::new();
    let mut live_task_states = HashMap::new();
    let tasks = ctx.db.all::<(String, String, Option<String>, i64)>(
        "SELECT id, base_state, subject, synthetic FROM tasks WHERE synthetic = 0 OR (synthetic = 1 AND kind = 'lead-research' AND subject IS NOT NULL)", [],
    )?;
    for (id, state, subject, synthetic) in tasks {
        if synthetic == 1 && let Some(subject) = subject.filter(|s| !s.is_empty()) {
            follow_up_tasks.insert(subject, (id, state));
        } else if synthetic == 0 {
            if let Some(i) = base.index.get(&id).filter(|i| base.entries[**i as usize].kind == "task") {
                live[*i as usize].0 = Some(state.clone());
            }
            live_task_states.insert(id, state);
        }
    }
    let designations = ctx.db.all::<DesignationRow>("SELECT * FROM designations", [])?.into_iter().map(|r| (r.object.clone(), r)).collect();
    for (e, now) in base.entries.iter().zip(&mut live) {
        match e.kind {
            "finding" => {
                let o = outcomes.get(&e.id);
                now.0 = Some(o.map_or("intake", |o| &o.state).to_owned());
                if let Some(s) = o.and_then(|o| o.verified_severity.clone()) {
                    now.1 = Some(s);
                }
            }
            "node" => now.0 = derived_all.nodes.get(&e.id).and_then(Value::as_str).map(str::to_owned),
            _ => {}
        }
    }
    let (derived, derived_index, derived_lower_index, derived_incoming) = build_derived_entries(&base, &derived_all.graveyard);
    let atlas = Arc::new(build_knowledge_atlas(repo, BuildAtlasOptions {
        policy: Some(ctx.policy.clone()), outcomes: Some(&derived_all.findings), node_statuses: Some(&derived_all.nodes), follow_ups: Some(&base.follow_ups), dctx: Some(&assessment),
        assessments: Some(&derived_all.assessments), live_task_states: Some(&live_task_states), ..Default::default()
    })?);
    Ok(Corpus {
        live, derived, derived_index, derived_lower_index, derived_incoming, outcomes, follow_up_tasks,
        live_task_states: Arc::new(live_task_states), node_statuses: Arc::new(derived_all.nodes), assessments: Arc::new(derived_all.assessments),
        designations, repo: Some(repo.clone()), atlas, finding_web: Arc::new(OnceLock::new()), atlas_built_at_ms: now_ms,
        baseline_current: repo.baseline_current.clone(), built_at: built_at(), base, derived_related: OnceLock::new(),
    })
}

// ---- words --------------------------------------------------------------------------------------------------------

/// Query tokens scored per entry. The MCP tools are unauthenticated, and each token costs time.
pub const MAX_QUERY_TOKENS: usize = 16;

impl Entry {
    /// What one word adds to the score.
    fn score_word(&self, word: &str) -> u32 {
        if has_word(&self.title().to_lowercase(), word) {
            return 3;
        }
        u32::from(has_word(&self.id.to_lowercase(), word) || self.texts().filter(|(k, _)| *k != "title").any(|(_, t)| has_word(&t.to_lowercase(), word)))
    }
}

const SHARDS: usize = 32;
const MAX_IDENT_BYTES: usize = 128;

fn is_ascii_alnum(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// True for a compound ASCII identifier like `fnd-081361`, `task-083132`, or `ossl_ed448_pubkey_verify`.
fn is_ascii_ident(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 3 || b.len() > MAX_IDENT_BYTES {
        return false;
    }
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    alnum(b[0]) && alnum(b[b.len() - 1])
        && b.iter().any(|&c| c == b'-' || c == b'_')
        && b.iter().all(|&c| alnum(c) || c == b'-' || c == b'_')
}

/// Calls `f` with each compound hyphenated/underscored ASCII identifier (e.g. `fnd-081361`, `ossl_ed448_pubkey_verify`)
/// in lowercased text, keeping security/symbol queries O(posting list) in `WordIndex`.
fn ident_runs(lower: &str, mut f: impl FnMut(&[u8])) {
    let is_ident_byte = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_';
    let is_sep = |b: u8| b == b'-' || b == b'_';
    for raw in lower.as_bytes().split(|b| !is_ident_byte(b)) {
        let start = raw.iter().position(|&b| !is_sep(b));
        let end = raw.iter().rposition(|&b| !is_sep(b));
        let (Some(s), Some(e)) = (start, end) else { continue };
        let trimmed = &raw[s..=e];
        if trimmed.len() >= 3 && trimmed.len() <= MAX_IDENT_BYTES && trimmed.iter().any(|&b| is_sep(b)) {
            f(trimmed);
        }
    }
}

/// Tokenize a search query preserving hyphenated/underscored identifiers (`FND-081361`, `TASK-083132`,
/// `ossl_ed448_pubkey_verify`) alongside regular words (>= 3 chars), lowercased and deduplicated in order.
pub fn search_tokens(raw: &str) -> Vec<String> {
    let norm = raw.to_lowercase();
    let mut out: Vec<String> = Vec::new();
    for raw_tok in norm.split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_')) {
        let tok = raw_tok.trim_matches(|c| c == '-' || c == '_');
        if tok.chars().count() >= 3 && !out.iter().any(|x| x == tok) {
            out.push(tok.to_owned());
        }
    }
    out
}

/// Intersect sorted posting lists starting from the shortest list.
fn intersect_sorted(lists: &[&[u32]]) -> Vec<u32> {
    if lists.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<&[u32]> = lists.to_vec();
    ordered.sort_unstable_by_key(|l| l.len());
    let first = ordered[0];
    if first.is_empty() {
        return Vec::new();
    }
    let mut out = first.to_vec();
    for other in &ordered[1..] {
        out.retain(|id| other.binary_search(id).is_ok());
        if out.is_empty() {
            break;
        }
    }
    out
}

/// The entries with a word in the title, and those with it anywhere.
type Postings = FxHashMap<u64, (Vec<u32>, Vec<u32>)>;

/// Word -> entries, for both pure ASCII alphanumeric words and compound hyphenated/underscored identifiers
/// (`FND-081361`, `TASK-083132`, `ossl_ed448_pubkey_verify`). Words are kept as 64-bit hashes.
struct WordIndex(Vec<Postings>);

fn hash(word: &[u8]) -> u64 {
    let mut h = FxHasher::default();
    word.hash(&mut h);
    h.finish()
}

impl WordIndex {
    fn build(entries: &[Entry]) -> WordIndex {
        let words: Vec<(Vec<u64>, Vec<u64>)> = entries.par_iter().map(|e| {
            let collect = |texts: &mut dyn Iterator<Item = &str>| {
                let mut v = vec![];
                texts.for_each(|t| {
                    let lower = t.to_lowercase();
                    ascii_runs(&lower, |w| v.push(hash(w)));
                    ident_runs(&lower, |w| v.push(hash(w)));
                });
                v.sort_unstable();
                v.dedup();
                v
            };
            (collect(&mut std::iter::once(e.title())), collect(&mut std::iter::once(e.id.as_str()).chain(e.texts().map(|(_, t)| t))))
        }).collect();
        WordIndex((0..SHARDS).into_par_iter().map(|shard| {
            let mut m = Postings::with_hasher(FxBuildHasher);
            let mine = |w: &&u64| (**w >> 59) as usize == shard;
            for (i, (title, any)) in words.iter().enumerate() {
                any.iter().filter(mine).for_each(|w| m.entry(*w).or_default().1.push(i as u32));
                title.iter().filter(mine).for_each(|w| m.entry(*w).or_default().0.push(i as u32));
            }
            m.values_mut().for_each(|(title, any)| { title.shrink_to_fit(); any.shrink_to_fit() });
            m
        }).collect())
    }
    fn get_bytes(&self, word: &[u8]) -> Option<&(Vec<u32>, Vec<u32>)> {
        let h = hash(word);
        self.0[(h >> 59) as usize].get(&h)
    }
    fn get(&self, word: &str) -> Option<&(Vec<u32>, Vec<u32>)> {
        self.get_bytes(word.as_bytes())
    }
}

// ---- duplicates ---------------------------------------------------------------------------------------------------

/// A text as `duplicate_check` compares it: its normal form, None without letters or digits, and its distinct words. Both
/// as 64-bit hashes.
pub struct Prepared {
    norm: Option<u64>,
    pub(super) words: Vec<u64>,
}

impl Prepared {
    /// `words_of`: the text the words are taken from.
    fn new(norm: &str, words_of: &str) -> Prepared {
        Prepared { norm: (!norm.is_empty()).then(|| word_hash(norm)), words: tokens(words_of).iter().map(|w| word_hash(w)).collect() }
    }
    pub fn draft(text: &str) -> Prepared {
        Prepared::new(&normalise_text(text), text)
    }
}

/// A word, or a whole text, as `Prepared` keeps it.
pub(super) fn word_hash(word: &str) -> u64 {
    let mut h = DefaultHasher::new();
    word.hash(&mut h);
    h.finish()
}

/// Whether `duplicate_check` compares the entry: its kind, and at least one text.
pub(super) fn is_compared(e: &Entry) -> bool {
    matches!(e.kind, "lead" | "task" | "finding" | "follow-up" | "graveyard")
        && ["title", "claim", "hypothesis", "question", "summary"].into_iter().any(|k| e.fields.contains(&k) && !e.text(k).is_empty())
}

/// The texts of an entry that a draft is compared with; none for the kinds that are not compared.
pub(super) fn duplicate_texts(e: &Entry) -> Vec<Prepared> {
    if !matches!(e.kind, "lead" | "task" | "finding" | "follow-up" | "graveyard") {
        return vec![];
    }
    let of = |k: &'static str| Some(e.text(k)).filter(|_| e.fields.contains(&k));
    ["title", "claim", "hypothesis", "question", "summary"].into_iter().filter_map(of).map(|t| { let norm = normalise_text(t); Prepared::new(&norm, &norm) })
        .filter(|t| t.norm.is_some()).collect()
}

#[derive(Default)]
pub(super) struct DupIndex {
    /// The entry of each text and how many words it has.
    pub texts: Vec<(u32, u32)>,
    /// Whole text -> texts.
    pub norms: FxHashMap<u64, Vec<u32>>,
    /// Word -> texts.
    pub words: FxHashMap<u64, Vec<u32>>,
    /// Texts with no word of three characters.
    wordless: Vec<u32>,
}

impl DupIndex {
    fn build(entries: &[Entry]) -> DupIndex {
        let texts: Vec<Vec<Prepared>> = entries.par_iter().map(duplicate_texts).collect();
        let mut out = DupIndex::default();
        for (i, t) in texts.iter().enumerate().flat_map(|(i, texts)| texts.iter().map(move |t| (i as u32, t))) {
            let at = out.texts.len() as u32;
            out.texts.push((i, t.words.len() as u32));
            out.norms.entry(t.norm.unwrap_or_default()).or_default().push(at);
            t.words.iter().for_each(|w| out.words.entry(*w).or_default().push(at));
            if t.words.is_empty() {
                out.wordless.push(at);
            }
        }
        out
    }

    /// Entry, highest similarity, duplicate. Similarity is 1 for equal texts, and the Jaccard index of the words otherwise.
    fn similar(&self, drafts: &[Prepared], p: &FollowUpPolicy) -> Vec<(u32, f64, bool)> {
        let mut found: FxHashMap<u32, (f64, bool)> = FxHashMap::default();
        let mut shared = vec![0u32; self.texts.len()];
        for d in drafts {
            let Some(norm) = d.norm else { continue };
            for t in self.norms.get(&norm).into_iter().flatten() {
                found.insert(self.texts[*t as usize].0, (1.0, true));
            }
            d.words.iter().filter_map(|w| self.words.get(w)).flatten().for_each(|t| shared[*t as usize] += 1);
            for ((entry, length), shared) in self.texts.iter().zip(&mut shared).filter(|(_, n)| **n > 0) {
                let n = f64::from(std::mem::take(shared));
                let (mine, theirs) = (d.words.len() as f64, f64::from(*length));
                let similarity = n / (mine + theirs - n);
                let best = found.entry(*entry).or_default();
                best.0 = best.0.max(similarity);
                best.1 |= mine >= p.min_tokens && theirs >= p.min_tokens && similarity >= p.similarity;
            }
        }
        // Two texts without words count as alike, for the entries found so far.
        if drafts.iter().any(|d| d.norm.is_some() && d.words.is_empty()) {
            for t in &self.wordless {
                if let Some(best) = found.get_mut(&self.texts[*t as usize].0) {
                    best.0 = 1.0;
                }
            }
        }
        found.into_iter().map(|(i, (best, dup))| (i, best, dup)).collect()
    }
}
