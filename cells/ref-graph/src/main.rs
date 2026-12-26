//! ref.graph@1 on a real node: indexed bidirectional edges combining the live ref.extract cell (every reference
//! between repos, cells, docs, memories, people, and goals on the mesh) with real-time dynamic edges added via `Add`.
use ce_ref_id::Ref;
use ce_wire::Server;
use refs_wire::ref_graph::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;

const MAX_LINKS: usize = 250;

fn state_dir() -> PathBuf {
    let d = std::env::var_os("REF_GRAPH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                .join(".local/state/live-refs/ref-graph")
        });
    std::fs::create_dir_all(&d).ok();
    d
}

/// The id ref.extract knows a thing by.
fn extract_id(r: &str) -> String {
    match Ref::parse(r) {
        Ok(Ref::Cell { api, .. }) => format!("api:{api}"),
        Ok(Ref::RepoAt { repo, .. }) => format!("repo:{repo}"),
        Ok(x) => x.id(),
        Err(_) => {
            if let Some(api) = r.strip_prefix("cell:") {
                format!("api:{api}")
            } else {
                r.to_string()
            }
        }
    }
}

/// In-memory bidirectional edge store backed by append-only `edges.jsonl` (migrating legacy `edges.json`).
#[derive(Default)]
pub struct GraphStore {
    path: PathBuf,
    out: HashMap<String, Vec<Edge>>,
    back: HashMap<String, Vec<Edge>>,
    seen: HashSet<(String, String, String)>,
    count: u64,
}

impl GraphStore {
    pub fn open(dir: PathBuf) -> Self {
        let mut s = Self {
            path: dir.join("edges.jsonl"),
            ..Default::default()
        };
        let legacy = dir.join("edges.json");
        if legacy.exists() {
            if let Ok(raw) = std::fs::read_to_string(&legacy) {
                if let Ok(edges) = serde_json::from_str::<Vec<Edge>>(&raw) {
                    for e in edges {
                        s.insert_mem(e);
                    }
                }
            }
        }
        if let Ok(f) = std::fs::File::open(&s.path) {
            for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(e) = serde_json::from_str::<Edge>(&line) {
                    s.insert_mem(e);
                }
            }
        }
        s
    }

    fn insert_mem(&mut self, e: Edge) -> bool {
        if e.from.is_empty() || e.to.is_empty() || e.from == e.to {
            return false;
        }
        let key = (e.from.clone(), e.to.clone(), e.why.clone());
        if !self.seen.insert(key) {
            return false;
        }
        self.out.entry(e.from.clone()).or_default().push(e.clone());
        self.back.entry(e.to.clone()).or_default().push(e);
        self.count += 1;
        true
    }

    pub fn add(&mut self, e: Edge) -> Result<u64, GraphError> {
        if e.from.trim().is_empty() || e.to.trim().is_empty() {
            return Err(GraphError::Invalid("from and to are required".into()));
        }
        if e.from == e.to {
            return Ok(self.count);
        }
        if self.insert_mem(e.clone()) {
            if let Some(p) = self.path.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
                .map_err(|err| GraphError::Unavailable(err.to_string()))?;
            let line = serde_json::to_string(&e)
                .map_err(|err| GraphError::Unavailable(err.to_string()))?;
            writeln!(f, "{line}").map_err(|err| GraphError::Unavailable(err.to_string()))?;
        }
        Ok(self.count)
    }

    pub fn local_step(&self, id: &str, dir: &Dir) -> Vec<Edge> {
        let mut res = Vec::new();
        if !matches!(dir, Dir::In) {
            if let Some(v) = self.out.get(id) {
                res.extend(v.iter().cloned());
            }
        }
        if !matches!(dir, Dir::Out) {
            if let Some(v) = self.back.get(id) {
                res.extend(v.iter().cloned());
            }
        }
        res
    }

    /// Pure local multi-hop BFS (used by tests and combined with ref.extract in `links`).
    pub fn local_bfs(&self, start: &str, dir: &Dir, depth: u32) -> Vec<Edge> {
        let max_depth = depth.clamp(1, 3);
        let mut out = Vec::new();
        let mut edge_seen: HashSet<(String, String, String)> = HashSet::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut q: VecDeque<(String, u32)> = VecDeque::new();
        visited.insert(start.to_string());
        q.push_back((start.to_string(), 0));
        while let Some((cur, d)) = q.pop_front() {
            if d >= max_depth || out.len() >= MAX_LINKS {
                break;
            }
            for e in self.local_step(&cur, dir) {
                let key = (e.from.clone(), e.to.clone(), e.why.clone());
                if edge_seen.insert(key) {
                    let next = if e.from == cur { e.to.clone() } else { e.from.clone() };
                    out.push(e);
                    if out.len() >= MAX_LINKS {
                        break;
                    }
                    if d + 1 < max_depth && visited.insert(next.clone()) {
                        q.push_back((next, d + 1));
                    }
                }
            }
        }
        out
    }
}

async fn extract_step(
    client: &mut Option<ce_wire::Client<ref_extract_api::RefExtract>>,
    id: &str,
    dir: &Dir,
) -> Vec<Edge> {
    if client.is_none() {
        if let Ok(tok) = ce_gate::self_proof::<ref_extract_api::RefExtract>(300) {
            if let Ok(c) = ce_wire::Client::<ref_extract_api::RefExtract>::connect_opts(
                "127.0.0.1:7700",
                tok,
                true,
                std::time::Duration::from_secs(5),
            )
            .await
            {
                *client = Some(c);
            }
        }
    }
    let Some(c) = client.as_ref() else {
        return vec![];
    };
    let Ok(Ok(refs)) = c
        .call::<ref_extract_api::RefsOf>(&ref_extract_api::RefsReq {
            id: id.to_string(),
            kinds: vec![],
            limit: 60,
        })
        .await
    else {
        // NotFound or transient error: keep local edges and do not fail the query.
        return vec![];
    };
    let ev = |r: &ref_extract_api::Ref| {
        r.evidence
            .first()
            .map(|e| {
                format!(
                    "{}:{}/{}:{} {}",
                    e.machine,
                    e.repo,
                    e.path,
                    e.line,
                    e.text.chars().take(120).collect::<String>()
                )
            })
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for r in refs
        .out
        .iter()
        .filter(|_| !matches!(dir, Dir::In))
        .chain(refs.back.iter().filter(|_| !matches!(dir, Dir::Out)))
    {
        out.push(Edge {
            from: r.from.clone(),
            to: r.to.clone(),
            why: format!("{}: {}", r.kind, r.why),
            evidence: ev(r),
        });
    }
    out
}

async fn links(store: Arc<RwLock<GraphStore>>, q: LinksReq) -> Result<Vec<Edge>, GraphError> {
    if q.reference.trim().is_empty() {
        return Err(GraphError::Invalid("reference is empty".into()));
    }
    let max_depth = q.depth.clamp(1, 3);
    let mut out = Vec::new();
    let mut edge_seen: HashSet<(String, String, String)> = HashSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, u32)> = VecDeque::new();
    let mut extract_client: Option<ce_wire::Client<ref_extract_api::RefExtract>> = None;

    let alias = extract_id(&q.reference);
    visited.insert(q.reference.clone());
    queue.push_back((q.reference.clone(), 0));
    if alias != q.reference {
        visited.insert(alias.clone());
        queue.push_back((alias, 0));
    }

    let mut extract_calls = 0usize;
    while let Some((cur, d)) = queue.pop_front() {
        if d >= max_depth || out.len() >= MAX_LINKS {
            break;
        }
        let mut step_edges = {
            let g = store.read().unwrap();
            g.local_step(&cur, &q.dir)
        };
        // Query ref.extract for root nodes and first-hop frontier (capped to avoid fan-out storms)
        if extract_calls < 16 {
            extract_calls += 1;
            let ex_id = extract_id(&cur);
            step_edges.extend(extract_step(&mut extract_client, &ex_id, &q.dir).await);
        }
        for e in step_edges {
            let key = (e.from.clone(), e.to.clone(), e.why.clone());
            if edge_seen.insert(key) {
                let next = if e.from == cur { e.to.clone() } else { e.from.clone() };
                out.push(e);
                if out.len() >= MAX_LINKS {
                    break;
                }
                if d + 1 < max_depth && visited.insert(next.clone()) {
                    queue.push_back((next, d + 1));
                }
            }
        }
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let me = ce_gate::node_identity().map_err(|e| e.to_string())?;
    let started = Instant::now();
    let store = Arc::new(RwLock::new(GraphStore::open(state_dir())));
    let gate = ce_gate::Gate::<RefGraph>::new(me.node_id(), ce_gate::mesh_roots()).into_fn();
    let s1 = store.clone();
    let s2 = store.clone();
    Server::<RefGraph>::new(gate)
        .on::<HealthOp, _, _>(move |_: (), _| async move {
            Ok(Health {
                ok: true,
                version: env!("CARGO_PKG_VERSION").into(),
                uptime_s: started.elapsed().as_secs(),
            })
        })
        .on::<Links, _, _>(move |q: LinksReq, _| {
            let s = s1.clone();
            async move { Ok(links(s, q).await) }
        })
        .on::<Add, _, _>(move |e: Edge, _| {
            let s = s2.clone();
            async move { Ok(s.write().unwrap().add(e)) }
        })
        .serve_door()
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bidirectional_multihop_and_persistence() {
        let dir = std::env::temp_dir().join(format!("ref-graph-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let mut s = GraphStore::open(dir.clone());
            assert_eq!(
                s.add(Edge {
                    from: "memory:a-1".into(),
                    to: "person:curtis".into(),
                    why: "ce-ref: mentions person".into(),
                    evidence: "memory.db".into()
                })
                .unwrap(),
                1
            );
            // duplicate is idempotent
            assert_eq!(
                s.add(Edge {
                    from: "memory:a-1".into(),
                    to: "person:curtis".into(),
                    why: "ce-ref: mentions person".into(),
                    evidence: "memory.db".into()
                })
                .unwrap(),
                1
            );
            assert_eq!(
                s.add(Edge {
                    from: "memory:a-2".into(),
                    to: "person:curtis".into(),
                    why: "ce-ref: truth fact".into(),
                    evidence: "memory.db".into()
                })
                .unwrap(),
                2
            );
        }
        // reload from disk
        let s = GraphStore::open(dir.clone());
        assert_eq!(s.local_bfs("memory:a-1", &Dir::Out, 1).len(), 1);
        assert_eq!(s.local_bfs("memory:a-1", &Dir::In, 1).len(), 0);
        assert_eq!(s.local_bfs("person:curtis", &Dir::In, 1).len(), 2);
        // depth=2 traverses memory:a-1 -> person:curtis <- memory:a-2
        let two = s.local_bfs("memory:a-1", &Dir::Both, 2);
        assert_eq!(two.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
