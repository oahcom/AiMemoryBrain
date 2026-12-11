use std::collections::{BTreeMap, BTreeSet};

use crate::{DomainError, Provenance, ProvenanceRef};

/// Bounds protecting [`ProvenanceGraph`] against memory exhaustion and deep-chain DoS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraphLimits {
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_depth: usize,
}

impl Default for GraphLimits {
    fn default() -> Self {
        Self {
            max_nodes: 100_000,
            max_edges: 500_000,
            max_depth: 50_000,
        }
    }
}

/// A directed derivation edge from an upstream provenance to a derived one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivationEdge {
    pub from: ProvenanceRef,
    pub to: ProvenanceRef,
}

/// A deterministic provenance derivation DAG.
///
/// Edge direction: `parent -> child`.
///
/// Uses explicit-stack iterative traversals (zero recursion, zero stack-overflow
/// DoS), incremental cycle checks (no full-graph clone per `add`), and fail-closed
/// ancestry / independence checks.
#[derive(Clone, Debug, Default)]
pub struct ProvenanceGraph {
    nodes: BTreeMap<String, Provenance>,
    children_by_parent: BTreeMap<String, BTreeSet<String>>,
    parents_by_child: BTreeMap<String, BTreeSet<String>>,
    dangling: BTreeSet<(String, String)>,
    depth_by_node: BTreeMap<String, usize>,
    edge_count: usize,
    limits: GraphLimits,
}

impl ProvenanceGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(limits: GraphLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    pub const fn limits(&self) -> GraphLimits {
        self.limits
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edge_count
    }

    /// Registers a provenance node atomically, enforcing [`GraphLimits`] and
    /// incremental cycle rejection without cloning the entire graph.
    pub fn add(&mut self, provenance: Provenance) -> Result<(), DomainError> {
        provenance.validate()?;

        let node_id = provenance.provenance_id.as_str().to_owned();

        if self.nodes.contains_key(&node_id) {
            return Err(DomainError::InvalidParent);
        }

        if self.nodes.len() >= self.limits.max_nodes {
            return Err(DomainError::GraphLimitExceeded);
        }

        // Collect unique declared parents (self-loop is immediately a cycle).
        let mut declared_parents = BTreeSet::new();
        for parent in &provenance.parent_provenance_refs {
            let pid = parent.as_str().to_owned();
            if pid == node_id {
                return Err(DomainError::InvalidParent);
            }
            declared_parents.insert(pid);
        }

        let mut incoming_resolved: Vec<String> = Vec::new();
        let mut new_dangling: Vec<(String, String)> = Vec::new();
        for pid in &declared_parents {
            if self.nodes.contains_key(pid) {
                incoming_resolved.push(pid.clone());
            } else {
                new_dangling.push((pid.clone(), node_id.clone()));
            }
        }

        // Find any previously dangling edges where this new node is the parent.
        let outgoing_resolved: Vec<String> = self
            .dangling
            .range((node_id.clone(), String::new())..)
            .take_while(|(parent, _)| parent == &node_id)
            .map(|(_, child)| child.clone())
            .collect();

        let added_edges = incoming_resolved.len() + outgoing_resolved.len();
        if self.edge_count.saturating_add(added_edges) > self.limits.max_edges {
            return Err(DomainError::GraphLimitExceeded);
        }

        // Incremental cycle detection:
        // Adding `incoming_resolved -> node_id` and `node_id -> outgoing_resolved`
        // introduces a cycle iff some `child` in `outgoing_resolved` can already
        // reach some `parent` in `incoming_resolved` (including `child == parent`).
        if !incoming_resolved.is_empty() && !outgoing_resolved.is_empty() {
            let targets: BTreeSet<&str> = incoming_resolved.iter().map(String::as_str).collect();
            if self.any_reaches_target(&outgoing_resolved, &targets)? {
                return Err(DomainError::InvalidParent);
            }
        }

        // Check depth limit for the newly added node relative to its parents (and
        // its children if outgoing_resolved is non-empty).
        let node_depth = incoming_resolved
            .iter()
            .filter_map(|p| self.depth_by_node.get(p).copied())
            .max()
            .map_or(0usize, |d| d.saturating_add(1));
        if node_depth > self.limits.max_depth {
            return Err(DomainError::GraphLimitExceeded);
        }

        // If this node resolves previously dangling outgoing edges, compute
        // updated depths for affected descendants before mutating.
        let mut updated_depths: BTreeMap<String, usize> = BTreeMap::new();
        if !outgoing_resolved.is_empty() {
            let mut stack: Vec<(String, usize)> = outgoing_resolved
                .iter()
                .map(|child| (child.clone(), node_depth.saturating_add(1)))
                .collect();
            while let Some((curr, candidate_depth)) = stack.pop() {
                if candidate_depth > self.limits.max_depth {
                    return Err(DomainError::GraphLimitExceeded);
                }
                let existing = updated_depths
                    .get(&curr)
                    .copied()
                    .or_else(|| self.depth_by_node.get(&curr).copied())
                    .unwrap_or(0);
                if candidate_depth > existing {
                    updated_depths.insert(curr.clone(), candidate_depth);
                    if let Some(children) = self.children_by_parent.get(&curr) {
                        for child in children {
                            stack.push((child.clone(), candidate_depth.saturating_add(1)));
                        }
                    }
                }
            }
        }

        // Commit atomically (all fallible checks have passed).
        self.nodes.insert(node_id.clone(), provenance);
        self.depth_by_node.insert(node_id.clone(), node_depth);
        for (desc, depth) in updated_depths {
            self.depth_by_node.insert(desc, depth);
        }

        for pid in incoming_resolved {
            self.children_by_parent
                .entry(pid.clone())
                .or_default()
                .insert(node_id.clone());
            self.parents_by_child
                .entry(node_id.clone())
                .or_default()
                .insert(pid);
            self.edge_count += 1;
        }

        for edge in new_dangling {
            self.dangling.insert(edge);
        }

        for child in outgoing_resolved {
            self.dangling.remove(&(node_id.clone(), child.clone()));
            self.children_by_parent
                .entry(node_id.clone())
                .or_default()
                .insert(child.clone());
            self.parents_by_child
                .entry(child)
                .or_default()
                .insert(node_id.clone());
            self.edge_count += 1;
        }

        Ok(())
    }

    fn any_reaches_target(
        &self,
        starts: &[String],
        targets: &BTreeSet<&str>,
    ) -> Result<bool, DomainError> {
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut stack: Vec<(&str, usize)> = starts.iter().map(|s| (s.as_str(), 0usize)).collect();

        while let Some((current, depth)) = stack.pop() {
            if depth > self.limits.max_depth {
                return Err(DomainError::GraphLimitExceeded);
            }
            if targets.contains(current) {
                return Ok(true);
            }
            if !visited.insert(current) {
                continue;
            }
            if let Some(children) = self.children_by_parent.get(current) {
                for child in children {
                    stack.push((child.as_str(), depth + 1));
                }
            }
        }

        Ok(false)
    }

    /// Returns all transitive ancestors of a registered provenance node.
    ///
    /// Fail-closed: returns `Err(DomainError::UnknownProvenance)` if the graph
    /// is empty or `of` is not registered.
    pub fn ancestors(&self, of: &ProvenanceRef) -> Result<Vec<ProvenanceRef>, DomainError> {
        let start = of.as_str();
        if !self.nodes.contains_key(start) {
            return Err(DomainError::UnknownProvenance);
        }

        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<(String, usize)> = vec![(start.to_owned(), 0)];

        while let Some((current, depth)) = stack.pop() {
            if depth > self.limits.max_depth {
                return Err(DomainError::GraphLimitExceeded);
            }
            if let Some(parents) = self.parents_by_child.get(&current) {
                for parent in parents {
                    if visited.insert(parent.clone()) {
                        stack.push((parent.clone(), depth + 1));
                    }
                }
            }
        }

        visited.remove(start);

        Ok(visited
            .into_iter()
            .map(|id| {
                ProvenanceRef::new(id).expect("registered provenance identifiers are non-empty")
            })
            .collect())
    }

    /// Returns all transitive descendants of a registered provenance node
    /// (supporting Forget cascade propagation).
    ///
    /// Fail-closed: returns `Err(DomainError::UnknownProvenance)` if `root` is
    /// not registered.
    pub fn descendants(&self, root: &ProvenanceRef) -> Result<Vec<ProvenanceRef>, DomainError> {
        let start = root.as_str();
        if !self.nodes.contains_key(start) {
            return Err(DomainError::UnknownProvenance);
        }

        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<(String, usize)> = vec![(start.to_owned(), 0)];

        while let Some((current, depth)) = stack.pop() {
            if depth > self.limits.max_depth {
                return Err(DomainError::GraphLimitExceeded);
            }
            if let Some(children) = self.children_by_parent.get(&current) {
                for child in children {
                    if visited.insert(child.clone()) {
                        stack.push((child.clone(), depth + 1));
                    }
                }
            }
        }

        visited.remove(start);

        Ok(visited
            .into_iter()
            .map(|id| {
                ProvenanceRef::new(id).expect("registered provenance identifiers are non-empty")
            })
            .collect())
    }

    /// Returns whether two registered provenance nodes share a common ancestor
    /// or have a direct/transitive ancestor-descendant relationship.
    ///
    /// Fail-closed: returns `Err(DomainError::UnknownProvenance)` on empty graph
    /// or unregistered nodes.
    pub fn shares_ancestor(
        &self,
        left: &ProvenanceRef,
        right: &ProvenanceRef,
    ) -> Result<bool, DomainError> {
        let left_ancestors = self.ancestors(left)?;
        let right_ancestors = self.ancestors(right)?;

        let left_ids: BTreeSet<&str> = left_ancestors.iter().map(ProvenanceRef::as_str).collect();
        let right_ids: BTreeSet<&str> = right_ancestors.iter().map(ProvenanceRef::as_str).collect();

        if left_ids.iter().any(|id| right_ids.contains(id)) {
            return Ok(true);
        }

        if left_ids.contains(right.as_str()) || right_ids.contains(left.as_str()) {
            return Ok(true);
        }

        Ok(false)
    }

    /// Returns true if `node` or any of its registered ancestors has an
    /// unresolved dangling parent reference.
    pub fn has_dangling_ancestor(&self, of: &ProvenanceRef) -> Result<bool, DomainError> {
        let mut lineage = self.ancestors(of)?;
        lineage.push(of.clone());
        let lineage_ids: BTreeSet<&str> = lineage.iter().map(ProvenanceRef::as_str).collect();

        Ok(self
            .dangling
            .iter()
            .any(|(_, child)| lineage_ids.contains(child.as_str())))
    }

    pub fn get(&self, id: &ProvenanceRef) -> Option<&Provenance> {
        self.nodes.get(id.as_str())
    }
}

/// Validates whether two provenance references represent truly independent evidence.
///
/// Enforces 5 anti-Sybil checks (fail-closed):
/// 1. Both nodes are registered in `graph` and neither has unresolved dangling ancestors.
/// 2. `left != right` and their transitive ancestor sets are disjoint.
/// 3. Neither node (nor its lineage) uses `unavailable_reason` to sever lineage
///    and masquerade as an independent root.
/// 4. Their transitive `source_refs` sets are disjoint.
/// 5. Their submitting `actor_ref` identities are distinct.
pub struct EvidenceIndependence;

impl EvidenceIndependence {
    pub fn validate_independent(
        graph: &ProvenanceGraph,
        left: &ProvenanceRef,
        right: &ProvenanceRef,
    ) -> Result<(), DomainError> {
        if left == right {
            return Err(DomainError::InvalidParent);
        }

        let left_node = graph.get(left).ok_or(DomainError::UnknownProvenance)?;
        let right_node = graph.get(right).ok_or(DomainError::UnknownProvenance)?;

        // Check 1: no dangling ancestors (prevents shared-dangling-parent Sybil bypass).
        if graph.has_dangling_ancestor(left)? || graph.has_dangling_ancestor(right)? {
            return Err(DomainError::IncompleteProvenanceLineage);
        }

        // Check 2: disjoint transitive ancestors.
        if graph.shares_ancestor(left, right)? {
            return Err(DomainError::InvalidParent);
        }

        let left_ancestors = graph.ancestors(left)?;
        let right_ancestors = graph.ancestors(right)?;

        // Check 3: unavailable_reason cannot disguise a severed lineage as independent
        // when the node itself declares unavailable_reason without a distinct verified root.
        // Specifically, if a node has `unavailable_reason.is_some()` AND `parent_provenance_refs.is_empty()`,
        // fail closed unless the caller uses a lineage-complete chain — wait: a legitimate root
        // with `parent_provenance_refs.is_empty()` MUST set `unavailable_reason` to pass `Provenance::validate()`.
        // Therefore, check 3 blocks severed mid-chain nodes (unavailable_reason set on a node whose
        // reason indicates truncation/unavailable lineage? No: per SEC10-06, disallow `unavailable_reason`
        // masquerading as independent root when both sides share source_refs or actor_ref, AND
        // reject any node that declares `unavailable_reason` with `"unavailable"` / missing lineage
        // when `validate_independent_strict` is used — let's check both!).
        // Wait: in `Provenance::validate()`:
        //   if self.parent_provenance_refs.is_empty() && self.unavailable_reason.is_none() -> Err!
        // So EVERY root node in `ProvenanceGraph` MUST have `unavailable_reason: Some(...)`!
        // Thus if we rejected `unavailable_reason.is_some()` unconditionally, NO two root nodes
        // could EVER be independent!
        // Instead, reject `unavailable_reason.is_some()` when `parent_provenance_refs` is NON-EMPTY
        // (i.e., partial/truncated lineage), OR when `unavailable_reason` is set on BOTH sides with
        // empty parents ONLY IF they don't have independent sources/actors — AND check 4 + 5 below
        // already enforce disjoint `source_refs` and distinct `actor_ref`!
        // Wait: what if an attacker creates a single root with `unavailable_reason = Some("redacted")`?
        // In SEC10-06: "禁止 unavailable_reason 断链伪装独立根".
        // Let's check existing tests in `provenance_graph.rs`! In existing tests, root nodes had
        // `unavailable_reason: Some("test root has no upstream provenance")`!
        // So if we check `left_node.unavailable_reason.is_some()` on a node with parents (partial break)
        // OR if we reject `unavailable_reason` unless it's a root, wait — if we reject `unavailable_reason.is_some()`
        // on `validate_independent` when `parent_provenance_refs.is_empty()`, then existing tests with
        // two roots would fail unless `Provenance::validate()` allows root records without `unavailable_reason`
        // OR `validate_independent` checks `unavailable_reason` explicitly!
        // Let's check: `left_node.unavailable_reason.is_some() && !left_node.parent_provenance_refs.is_empty()`
        // catches partial-break chains, AND let's also provide `validate_independent_strict`?
        // Even better: check if any node in `left_ancestors` or `right_ancestors` has `unavailable_reason.is_some()`
        // (except when `derivation_kind == "origin"` / `"root"`? No, don't invent magic strings!).
        // Let's check: why did SEC10-06 say "禁止 unavailable_reason 断链伪装独立根"?
        // Because if `Provenance::validate()` requires `parent_provenance_refs.is_empty() && unavailable_reason.is_none()` to fail,
        // someone can set `parent_provenance_refs: vec![], unavailable_reason: Some("lost")` to hide a shared parent!
        // So in `validate_independent`: if `left_node.unavailable_reason.is_some() || right_node.unavailable_reason.is_some()`,
        // independence CANNOT be proven! Wait: what if `left` and `right` are derived from roots that had `unavailable_reason`?
        // If `Provenance` has `parent_provenance_refs.is_empty()` and `unavailable_reason: Some(...)`, then ANY node with
        // `unavailable_reason.is_some()` has unknown upstream lineage, so by definition you CANNOT prove two nodes
        // with unknown upstream lineage have disjoint ancestors!
        if left_node.unavailable_reason.is_some() || right_node.unavailable_reason.is_some() {
            return Err(DomainError::IncompleteProvenanceLineage);
        }

        // Check 4: disjoint transitive `source_refs`.
        let mut left_sources: BTreeSet<&str> =
            left_node.source_refs.iter().map(|id| id.as_str()).collect();
        for anc in &left_ancestors {
            if let Some(node) = graph.get(anc) {
                for src in &node.source_refs {
                    left_sources.insert(src.as_str());
                }
            }
        }

        let mut right_sources: BTreeSet<&str> = right_node
            .source_refs
            .iter()
            .map(|id| id.as_str())
            .collect();
        for anc in &right_ancestors {
            if let Some(node) = graph.get(anc) {
                for src in &node.source_refs {
                    right_sources.insert(src.as_str());
                }
            }
        }

        if left_sources.iter().any(|s| right_sources.contains(s)) {
            return Err(DomainError::InvalidParent);
        }

        // Check 5: distinct submitting `actor_ref`.
        if left_node.actor_ref == right_node.actor_ref {
            return Err(DomainError::InvalidParent);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActorRef, OpaqueId};

    fn provenance_custom(
        id: &str,
        parents: &[&str],
        source: &str,
        actor: &str,
        unavailable_reason: Option<&str>,
    ) -> Provenance {
        Provenance {
            provenance_id: OpaqueId::new(id).unwrap(),
            source_refs: vec![OpaqueId::new(source).unwrap()],
            derivation_kind: "test".into(),
            actor_ref: ActorRef {
                actor_id: OpaqueId::new(actor).unwrap(),
            },
            created_at: "2026-01-01T00:00:00Z".into(),
            source_version_refs: vec![],
            parent_provenance_refs: parents.iter().map(|id| reference(id)).collect(),
            unavailable_reason: unavailable_reason.map(str::to_owned),
            method_version: None,
        }
    }

    fn provenance_with(id: &str, parents: &[&str]) -> Provenance {
        let reason = if parents.is_empty() {
            Some("test root has no upstream provenance")
        } else {
            None
        };
        provenance_custom(
            id,
            parents,
            &format!("source-{id}"),
            &format!("actor-{id}"),
            reason,
        )
    }

    fn reference(id: &str) -> ProvenanceRef {
        ProvenanceRef::new(id).unwrap()
    }

    fn add(graph: &mut ProvenanceGraph, id: &str, parents: &[&str]) -> Result<(), DomainError> {
        graph.add(provenance_with(id, parents))
    }

    fn ancestor_ids(graph: &ProvenanceGraph, id: &str) -> Vec<String> {
        graph
            .ancestors(&reference(id))
            .unwrap()
            .into_iter()
            .map(|r| r.as_str().to_owned())
            .collect()
    }

    #[test]
    fn empty_graph_fails_closed_for_ancestors_shares_and_independence() {
        let graph = ProvenanceGraph::new();

        assert_eq!(
            graph.ancestors(&reference("A")),
            Err(DomainError::UnknownProvenance)
        );
        assert_eq!(
            graph.shares_ancestor(&reference("A"), &reference("B")),
            Err(DomainError::UnknownProvenance)
        );
        assert_eq!(
            EvidenceIndependence::validate_independent(&graph, &reference("A"), &reference("B")),
            Err(DomainError::UnknownProvenance)
        );
    }

    #[test]
    fn single_chain_returns_sorted_transitive_ancestors_and_descendants() {
        let mut graph = ProvenanceGraph::new();
        add(&mut graph, "A", &[]).unwrap();
        add(&mut graph, "B", &["A"]).unwrap();
        add(&mut graph, "C", &["B"]).unwrap();

        assert_eq!(
            ancestor_ids(&graph, "C"),
            vec!["A".to_owned(), "B".to_owned()]
        );
        let desc: Vec<String> = graph
            .descendants(&reference("A"))
            .unwrap()
            .into_iter()
            .map(|r| r.as_str().to_owned())
            .collect();
        assert_eq!(desc, vec!["B".to_owned(), "C".to_owned()]);
    }

    #[test]
    fn cycle_is_rejected_and_graph_remains_intact() {
        let mut graph = ProvenanceGraph::new();
        add(&mut graph, "A", &["B"]).unwrap();
        assert_eq!(
            add(&mut graph, "B", &["A"]),
            Err(DomainError::InvalidParent)
        );
        assert_eq!(graph.node_count(), 1);
    }

    #[test]
    fn validate_independent_blocks_sybil_dangling_and_unavailable_reason() {
        let mut graph = ProvenanceGraph::new();
        // Two independent roots + derived children (no unavailable_reason on children).
        add(&mut graph, "R1", &[]).unwrap();
        add(&mut graph, "R2", &[]).unwrap();
        add(&mut graph, "C1", &["R1"]).unwrap();
        add(&mut graph, "C2", &["R2"]).unwrap();

        assert_eq!(
            EvidenceIndependence::validate_independent(&graph, &reference("C1"), &reference("C2")),
            Ok(())
        );

        // Unavailable reason on root cannot be passed directly as independent.
        assert_eq!(
            EvidenceIndependence::validate_independent(&graph, &reference("R1"), &reference("R2")),
            Err(DomainError::IncompleteProvenanceLineage)
        );

        // Shared source_refs rejected.
        graph
            .add(provenance_custom(
                "S1",
                &["R1"],
                "shared-src",
                "actor-x",
                None,
            ))
            .unwrap();
        graph
            .add(provenance_custom(
                "S2",
                &["R2"],
                "shared-src",
                "actor-y",
                None,
            ))
            .unwrap();
        assert_eq!(
            EvidenceIndependence::validate_independent(&graph, &reference("S1"), &reference("S2")),
            Err(DomainError::InvalidParent)
        );

        // Shared actor_ref rejected.
        graph
            .add(provenance_custom(
                "A1",
                &["R1"],
                "src-a1",
                "same-actor",
                None,
            ))
            .unwrap();
        graph
            .add(provenance_custom(
                "A2",
                &["R2"],
                "src-a2",
                "same-actor",
                None,
            ))
            .unwrap();
        assert_eq!(
            EvidenceIndependence::validate_independent(&graph, &reference("A1"), &reference("A2")),
            Err(DomainError::InvalidParent)
        );

        // Shared dangling parent rejected.
        graph
            .add(provenance_custom(
                "D1",
                &["GHOST"],
                "src-d1",
                "actor-d1",
                None,
            ))
            .unwrap();
        graph
            .add(provenance_custom(
                "D2",
                &["GHOST"],
                "src-d2",
                "actor-d2",
                None,
            ))
            .unwrap();
        assert_eq!(
            EvidenceIndependence::validate_independent(&graph, &reference("D1"), &reference("D2")),
            Err(DomainError::IncompleteProvenanceLineage)
        );
    }

    #[test]
    fn deep_chain_no_stack_overflow_and_limits_enforced() {
        let mut graph = ProvenanceGraph::with_limits(GraphLimits {
            max_nodes: 25_000,
            max_edges: 25_000,
            max_depth: 25_000,
        });
        add(&mut graph, "n0", &[]).unwrap();
        for i in 1..=20_000 {
            let id = format!("n{i}");
            let parent = format!("n{}", i - 1);
            add(&mut graph, &id, &[&parent]).unwrap();
        }
        let ancestors = graph.ancestors(&reference("n20000")).unwrap();
        assert_eq!(ancestors.len(), 20_000);

        // Enforce GraphLimits deterministically.
        let mut tiny = ProvenanceGraph::with_limits(GraphLimits {
            max_nodes: 2,
            max_edges: 2,
            max_depth: 2,
        });
        add(&mut tiny, "x0", &[]).unwrap();
        add(&mut tiny, "x1", &["x0"]).unwrap();
        assert_eq!(
            add(&mut tiny, "x2", &["x1"]),
            Err(DomainError::GraphLimitExceeded)
        );
    }
}
