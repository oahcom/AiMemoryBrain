use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::{DomainError, Provenance, ProvenanceRef};

/// A directed derivation edge from an upstream provenance to a derived one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivationEdge {
    pub from: ProvenanceRef,
    pub to: ProvenanceRef,
}

/// A deterministic provenance derivation graph.
///
/// Edge direction: parent -> child.
///
/// Unregistered parents are retained as dangling references and resolved
/// whenever a new provenance node is registered.
#[derive(Clone, Debug, Default)]
pub struct ProvenanceGraph {
    nodes: BTreeMap<String, Provenance>,
    edges: BTreeSet<(String, String)>,
    dangling: BTreeSet<(String, String)>,
}

impl ProvenanceGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a provenance node, taking its lineage from the record itself.
    ///
    /// `Provenance::parent_provenance_refs` is the sole source of derivation
    /// edges; `Provenance::source_refs` is intentionally not interpreted as
    /// lineage. Taking parents as a second argument would let a caller declare
    /// one lineage on the record and a different one on the graph.
    ///
    /// The record is validated first, so an unexplainable record (no parents,
    /// no unavailable reason) cannot enter the graph at all.
    ///
    /// The operation is atomic: if cycle detection fails, the original graph
    /// remains unchanged.
    pub fn add(&mut self, provenance: Provenance) -> Result<(), DomainError> {
        provenance.validate()?;

        let node_id = provenance.provenance_id.as_str().to_owned();

        if self.nodes.contains_key(&node_id) {
            return Err(DomainError::InvalidParent);
        }

        // The only authoritative source of lineage is the record itself.
        let parents = provenance.parent_provenance_refs.clone();

        // Work on a candidate graph so every failure leaves `self` unchanged.
        let mut candidate = self.clone();

        candidate.nodes.insert(node_id.clone(), provenance);

        for parent in &parents {
            let parent_id = parent.as_str().to_owned();

            if candidate.nodes.contains_key(&parent_id) {
                candidate.edges.insert((parent_id, node_id.clone()));
            } else {
                candidate.dangling.insert((parent_id, node_id.clone()));
            }
        }

        // Re-resolve every dangling parent reference.
        //
        // A dangling edge is stored as (parent, child).
        // Its child is already registered; only its parent may be missing.
        let resolved: Vec<(String, String)> = candidate
            .dangling
            .iter()
            .filter(|(parent, _)| candidate.nodes.contains_key(parent))
            .cloned()
            .collect();

        for edge in resolved {
            candidate.dangling.remove(&edge);
            candidate.edges.insert(edge);
        }

        // Reject cycles across the complete resolved graph.
        if !candidate.is_acyclic() {
            return Err(DomainError::InvalidParent);
        }

        // Commit only after all validation succeeds.
        *self = candidate;

        Ok(())
    }

    /// Returns all transitive ancestors of a registered provenance node.
    ///
    /// The result excludes `of` itself and is sorted lexicographically
    /// by ProvenanceRef::as_str().
    pub fn ancestors(&self, of: &ProvenanceRef) -> Result<Vec<ProvenanceRef>, DomainError> {
        // Empty graphs have no known ancestry.
        if self.nodes.is_empty() {
            return Ok(Vec::new());
        }

        let start = of.as_str();

        if !self.nodes.contains_key(start) {
            return Err(DomainError::InvalidParent);
        }

        let mut visited: HashSet<String> = HashSet::new();
        let mut pending: Vec<String> = vec![start.to_owned()];

        while let Some(current) = pending.pop() {
            // Traverse incoming edges: parent -> current.
            for (parent, child) in &self.edges {
                if child == &current && visited.insert(parent.clone()) {
                    pending.push(parent.clone());
                }
            }
        }

        visited.remove(start);

        let mut result: Vec<ProvenanceRef> = visited
            .into_iter()
            .map(|id| {
                ProvenanceRef::new(id).expect("registered provenance identifiers are non-empty")
            })
            .collect();

        result.sort_by(|left, right| left.as_str().cmp(right.as_str()));

        Ok(result)
    }

    /// Returns whether two provenance nodes share a common ancestor.
    ///
    /// A direct ancestor/descendant relationship also counts as shared
    /// lineage, even when the intersection of the strict ancestor sets
    /// would otherwise be empty.
    pub fn shares_ancestor(
        &self,
        left: &ProvenanceRef,
        right: &ProvenanceRef,
    ) -> Result<bool, DomainError> {
        if self.nodes.is_empty() {
            return Ok(false);
        }

        let left_ancestors = self.ancestors(left)?;
        let right_ancestors = self.ancestors(right)?;

        let left_ids: HashSet<&str> = left_ancestors.iter().map(ProvenanceRef::as_str).collect();

        let right_ids: HashSet<&str> = right_ancestors.iter().map(ProvenanceRef::as_str).collect();

        // Strict ancestor-set intersection.
        if left_ids.iter().any(|id| right_ids.contains(id)) {
            return Ok(true);
        }

        // Include direct and transitive ancestor/descendant relationships.
        if left_ids.contains(right.as_str()) || right_ids.contains(left.as_str()) {
            return Ok(true);
        }

        Ok(false)
    }

    /// Checks whether the registered graph is acyclic.
    ///
    /// DFS colors:
    ///   0 = white (unvisited)
    ///   1 = gray  (currently on recursion stack)
    ///   2 = black (fully processed)
    ///
    /// An edge to a gray node indicates a cycle.
    fn is_acyclic(&self) -> bool {
        let mut adjacency: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for node in self.nodes.keys() {
            adjacency.entry(node.clone()).or_default();
        }

        for (from, to) in &self.edges {
            adjacency.entry(from.clone()).or_default().push(to.clone());
        }

        for children in adjacency.values_mut() {
            children.sort();
            children.dedup();
        }

        let mut colors: HashMap<String, u8> = HashMap::new();

        for node in self.nodes.keys() {
            if colors.get(node).copied().unwrap_or(0) == 0
                && !Self::visit(node, &adjacency, &mut colors)
            {
                return false;
            }
        }

        true
    }

    fn visit(
        node: &str,
        adjacency: &BTreeMap<String, Vec<String>>,
        colors: &mut HashMap<String, u8>,
    ) -> bool {
        // Gray: revisiting a node on the active DFS path means a cycle.
        if colors.get(node).copied() == Some(1) {
            return false;
        }

        // Black: this subtree has already been completely checked.
        if colors.get(node).copied() == Some(2) {
            return true;
        }

        colors.insert(node.to_owned(), 1);

        if let Some(children) = adjacency.get(node) {
            for child in children {
                if !Self::visit(child, adjacency, colors) {
                    return false;
                }
            }
        }

        colors.insert(node.to_owned(), 2);

        true
    }
}

/// Validates whether two provenance references represent independent evidence.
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

        if graph.shares_ancestor(left, right)? {
            return Err(DomainError::InvalidParent);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActorRef, OpaqueId};

    fn provenance_with(id: &str, parents: &[&str]) -> Provenance {
        Provenance {
            provenance_id: OpaqueId::new(id).unwrap(),
            source_refs: vec![OpaqueId::new("source-test").unwrap()],
            derivation_kind: "test".into(),
            actor_ref: ActorRef {
                actor_id: OpaqueId::new("actor-test").unwrap(),
            },
            created_at: "2026-01-01T00:00:00Z".into(),
            source_version_refs: vec![],
            parent_provenance_refs: parents.iter().map(|id| reference(id)).collect(),
            // A root has no lineage, so it must say why (DM2-11).
            unavailable_reason: if parents.is_empty() {
                Some("test root has no upstream provenance".into())
            } else {
                None
            },
            method_version: None,
        }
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
            .map(|reference| reference.as_str().to_owned())
            .collect()
    }

    // 1. Empty graph.
    #[test]
    fn empty_graph_has_no_ancestors_or_shared_ancestry() {
        let graph = ProvenanceGraph::new();

        assert_eq!(graph.ancestors(&reference("A")).unwrap(), Vec::new());

        assert!(!graph
            .shares_ancestor(&reference("A"), &reference("B"))
            .unwrap());
    }

    // 2. Single chain A -> B -> C.
    #[test]
    fn single_chain_returns_sorted_transitive_ancestors() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &[]).unwrap();
        add(&mut graph, "B", &["A"]).unwrap();
        add(&mut graph, "C", &["B"]).unwrap();

        assert_eq!(
            ancestor_ids(&graph, "C"),
            vec!["A".to_owned(), "B".to_owned()]
        );
    }

    // 2b. A record with neither lineage nor an unavailable reason must never
    // enter the graph, and a rejected add must leave no partial state.
    //
    // Without this test, deleting `provenance.validate()?` from `add` keeps the
    // whole suite green — the DM2-11 rule would hold for records checked
    // directly but not for records entering through the graph.
    #[test]
    fn unexplainable_provenance_is_refused_without_partial_state() {
        let mut graph = ProvenanceGraph::new();

        let mut orphan = provenance_with("ORPHAN", &[]);
        orphan.unavailable_reason = None;

        assert_eq!(
            graph.add(orphan),
            Err(DomainError::IncompleteProvenanceLineage)
        );

        // Prove nothing was registered: re-adding the same identity would fail
        // with InvalidParent if it were present, and succeed if it is absent.
        let mut explainable = provenance_with("ORPHAN", &[]);
        explainable.unavailable_reason = Some("source never captured".into());
        graph
            .add(explainable)
            .expect("a refused record must not occupy the identity");

        // The graph is still usable afterwards.
        add(&mut graph, "ROOT", &[]).unwrap();
        add(&mut graph, "CHILD", &["ROOT"]).unwrap();
        assert_eq!(ancestor_ids(&graph, "CHILD"), vec!["ROOT".to_owned()]);
    }

    // 2c. Lineage comes from the record, not from a second caller-supplied
    // list: a record declaring no parents is a root even if the caller wishes
    // otherwise, because there is no other argument to wish with.
    #[test]
    fn lineage_is_taken_from_the_record_only() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "ROOT", &[]).unwrap();
        add(&mut graph, "CHILD", &["ROOT"]).unwrap();

        assert_eq!(ancestor_ids(&graph, "CHILD"), vec!["ROOT".to_owned()]);
        assert_eq!(
            ancestor_ids(&graph, "ROOT"),
            Vec::<String>::new(),
            "the root's own record declares no parents, so it has no ancestors"
        );
    }

    // 3. Diamond A -> B, A -> C, B -> D, C -> D.
    #[test]
    fn diamond_graph_returns_unique_ancestors() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &[]).unwrap();
        add(&mut graph, "B", &["A"]).unwrap();
        add(&mut graph, "C", &["A"]).unwrap();
        add(&mut graph, "D", &["B", "C"]).unwrap();

        let ancestors = ancestor_ids(&graph, "D");

        assert_eq!(
            ancestors,
            vec!["A".to_owned(), "B".to_owned(), "C".to_owned()]
        );

        let unique: HashSet<&str> = ancestors.iter().map(String::as_str).collect();

        assert_eq!(unique.len(), ancestors.len());
    }

    // 4. Cycle detection A -> B -> A.
    #[test]
    fn cycle_is_rejected() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &[]).unwrap();
        add(&mut graph, "B", &["A"]).unwrap();

        assert_eq!(
            add(&mut graph, "A", &["B"]),
            Err(DomainError::InvalidParent)
        );
    }

    // 5. Failed add rolls back all candidate state.
    #[test]
    fn failed_add_rolls_back_graph_state() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &[]).unwrap();
        add(&mut graph, "B", &["A"]).unwrap();

        let result = add(&mut graph, "A", &["B"]);

        assert_eq!(result, Err(DomainError::InvalidParent));

        // The original graph still contains A and B.
        assert!(graph.nodes.contains_key("A"));
        assert!(graph.nodes.contains_key("B"));
        assert_eq!(graph.nodes.len(), 2);

        // The only formal edge is still A -> B.
        assert_eq!(
            graph.edges,
            BTreeSet::from([("A".to_owned(), "B".to_owned())])
        );

        // No dangling state was introduced by the failed operation.
        assert!(graph.dangling.is_empty());

        assert_eq!(ancestor_ids(&graph, "B"), vec!["A".to_owned()]);
    }

    // 6. An unresolved parent is resolved when it is registered later.
    #[test]
    fn dangling_parent_is_resolved_after_out_of_order_registration() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &["B"]).unwrap();

        assert!(graph.edges.is_empty());
        assert_eq!(
            graph.dangling,
            BTreeSet::from([("B".to_owned(), "A".to_owned())])
        );

        add(&mut graph, "B", &[]).unwrap();

        assert_eq!(ancestor_ids(&graph, "A"), vec!["B".to_owned()]);

        assert!(graph.dangling.is_empty());

        assert_eq!(
            graph.edges,
            BTreeSet::from([("B".to_owned(), "A".to_owned())])
        );
    }

    // 7. Shared ancestry rejects independence; isolated nodes are independent.
    #[test]
    fn independence_checks_shared_and_separate_lineage() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "ROOT", &[]).unwrap();
        add(&mut graph, "LEFT", &["ROOT"]).unwrap();
        add(&mut graph, "RIGHT", &["ROOT"]).unwrap();

        add(&mut graph, "ISOLATED_A", &[]).unwrap();
        add(&mut graph, "ISOLATED_B", &[]).unwrap();

        assert_eq!(
            EvidenceIndependence::validate_independent(
                &graph,
                &reference("LEFT"),
                &reference("RIGHT"),
            ),
            Err(DomainError::InvalidParent)
        );

        assert_eq!(
            EvidenceIndependence::validate_independent(
                &graph,
                &reference("ISOLATED_A"),
                &reference("ISOLATED_B"),
            ),
            Ok(())
        );
    }

    // 8. A provenance node cannot be independent from itself.
    #[test]
    fn same_node_is_not_independent_from_itself() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &[]).unwrap();

        assert_eq!(
            EvidenceIndependence::validate_independent(&graph, &reference("A"), &reference("A"),),
            Err(DomainError::InvalidParent)
        );
    }

    // Additional: a direct ancestor/descendant pair is not independent.
    #[test]
    fn ancestor_and_descendant_are_not_independent() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &[]).unwrap();
        add(&mut graph, "B", &["A"]).unwrap();

        assert_eq!(
            graph.shares_ancestor(&reference("A"), &reference("B")),
            Ok(true)
        );

        assert_eq!(
            EvidenceIndependence::validate_independent(&graph, &reference("A"), &reference("B"),),
            Err(DomainError::InvalidParent)
        );
    }

    // Additional: duplicate registration is rejected without mutation.
    #[test]
    fn duplicate_registration_is_rejected() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &[]).unwrap();

        assert_eq!(add(&mut graph, "A", &[]), Err(DomainError::InvalidParent));

        assert_eq!(graph.nodes.len(), 1);
        assert!(graph.edges.is_empty());
        assert!(graph.dangling.is_empty());
    }

    // Builds a graph through the private fields so `is_acyclic()` can be
    // exercised directly, independently of `add()`'s error mapping.
    fn graph_with_raw_edges(nodes: &[&str], edges: &[(&str, &str)]) -> ProvenanceGraph {
        let mut graph = ProvenanceGraph::new();

        for id in nodes {
            graph
                .nodes
                .insert((*id).to_owned(), provenance_with(id, &[]));
        }

        for (from, to) in edges {
            graph.edges.insert(((*from).to_owned(), (*to).to_owned()));
        }

        graph
    }

    // Returns the graph plus the registration sequence actually used, so a
    // determinism test can prove its inputs differed.
    fn build_in_order(order: &[&str]) -> (ProvenanceGraph, Vec<String>) {
        let mut graph = ProvenanceGraph::new();
        let mut insertion_order = Vec::new();

        for id in order {
            let parents: &[&str] = match *id {
                "A" => &[],
                "B" => &["A"],
                "C" => &["A"],
                "D" => &["B", "C", "missing"],
                _ => panic!("unexpected test provenance identifier"),
            };

            add(&mut graph, id, parents)
                .expect("the test graph must accept every acyclic registration order");

            insertion_order.push((*id).to_owned());
        }

        (graph, insertion_order)
    }

    // Canonical bytes. The ordering is supplied by the production containers
    // (`nodes` is a BTreeMap, `edges`/`dangling` are BTreeSets); this function
    // performs no sorting of its own.
    fn canonical_bytes(graph: &ProvenanceGraph) -> Vec<u8> {
        let mut out = String::new();

        for (id, provenance) in &graph.nodes {
            out.push_str(id);
            out.push('\u{1f}');
            out.push_str(
                &serde_json::to_string(provenance).expect("a registered provenance must serialize"),
            );
            out.push('\u{1e}');
        }

        for (from, to) in &graph.edges {
            out.push_str(from);
            out.push_str("->");
            out.push_str(to);
            out.push('\u{1e}');
        }

        for (from, to) in &graph.dangling {
            out.push_str("dangling:");
            out.push_str(from);
            out.push_str("->");
            out.push_str(to);
            out.push('\u{1e}');
        }

        out.into_bytes()
    }

    // INVARIANT: A — the cycle detector distinguishes cyclic graphs from
    // acyclic graphs, for both three-node and four-node cycles.
    // RED WHEN: the DFS gray-node rejection in visit() is removed, or
    // is_acyclic() is changed to always return true or always return false.
    #[test]
    fn cycle_detector_distinguishes_cycles_from_acyclic_graphs() {
        let three_node_cycle =
            graph_with_raw_edges(&["A", "B", "C"], &[("A", "B"), ("B", "C"), ("C", "A")]);
        let three_node_acyclic = graph_with_raw_edges(&["A", "B", "C"], &[("A", "B"), ("B", "C")]);

        assert!(!three_node_cycle.is_acyclic());
        assert!(three_node_acyclic.is_acyclic());

        let four_node_cycle = graph_with_raw_edges(
            &["A", "B", "C", "D"],
            &[("A", "B"), ("B", "C"), ("C", "D"), ("D", "A")],
        );
        let four_node_acyclic = graph_with_raw_edges(
            &["A", "B", "C", "D"],
            &[("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")],
        );

        assert!(!four_node_cycle.is_acyclic());
        assert!(four_node_acyclic.is_acyclic());
    }

    // INVARIANT: A — add() rejects a three-node cycle specifically because the
    // final parent reference closes it, while an otherwise identical
    // registration with a different parent succeeds.
    // RED WHEN: the candidate-wide is_acyclic() check is removed from add(),
    // or is moved before dangling references are resolved.
    //
    // InvalidParent is shared with duplicate-registration and unknown-node
    // rejection, so this variant alone does not prove cycle detection;
    // cycle_detector_distinguishes_cycles_from_acyclic_graphs does.
    #[test]
    fn three_node_cycle_is_rejected_because_of_the_closing_edge() {
        let mut cyclic = ProvenanceGraph::new();

        // Step 1: C -> A is retained as dangling because C is not registered.
        add(&mut cyclic, "A", &["C"])
            .expect("the first registration must retain its missing parent");

        assert_eq!(
            cyclic.nodes.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["A"]
        );
        assert!(cyclic.edges.is_empty());
        assert_eq!(
            cyclic.dangling.iter().cloned().collect::<Vec<_>>(),
            vec![("C".to_owned(), "A".to_owned())]
        );

        // Step 2: A -> B becomes a resolved edge.
        add(&mut cyclic, "B", &["A"])
            .expect("the second registration must create the resolved edge");

        assert_eq!(
            cyclic.nodes.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["A", "B"]
        );
        assert_eq!(
            cyclic.edges.iter().cloned().collect::<Vec<_>>(),
            vec![("A".to_owned(), "B".to_owned())]
        );
        assert_eq!(
            cyclic.dangling.iter().cloned().collect::<Vec<_>>(),
            vec![("C".to_owned(), "A".to_owned())]
        );

        let nodes_before: Vec<String> = cyclic.nodes.keys().cloned().collect();
        let edges_before: Vec<(String, String)> = cyclic.edges.iter().cloned().collect();
        let dangling_before: Vec<(String, String)> = cyclic.dangling.iter().cloned().collect();

        // Step 3: B -> C closes C -> A -> B -> C once C -> A is resolved.
        assert!(matches!(
            add(&mut cyclic, "C", &["B"]),
            Err(DomainError::InvalidParent)
        ));

        assert_eq!(
            cyclic.nodes.keys().cloned().collect::<Vec<_>>(),
            nodes_before
        );
        assert_eq!(
            cyclic.edges.iter().cloned().collect::<Vec<_>>(),
            edges_before
        );
        assert_eq!(
            cyclic.dangling.iter().cloned().collect::<Vec<_>>(),
            dangling_before
        );

        // Differential control: changing C's parent from B to D removes the
        // closing edge. C contributes only C -> A once its dangling reference
        // resolves, so the cycle C -> A -> B -> C no longer exists.
        let mut acyclic = ProvenanceGraph::new();

        add(&mut acyclic, "A", &["C"])
            .expect("the control graph must retain the initial dangling edge");
        add(&mut acyclic, "B", &["A"])
            .expect("the control graph must create the same resolved edge");

        assert_eq!(
            acyclic.nodes.keys().cloned().collect::<Vec<_>>(),
            nodes_before
        );
        assert_eq!(
            acyclic.edges.iter().cloned().collect::<Vec<_>>(),
            edges_before
        );
        assert_eq!(
            acyclic.dangling.iter().cloned().collect::<Vec<_>>(),
            dangling_before
        );

        add(&mut acyclic, "C", &["D"])
            .expect("changing the closing parent to D must avoid the cycle");

        assert_eq!(
            acyclic.nodes.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["A", "B", "C"]
        );
        assert_eq!(
            acyclic.edges.iter().cloned().collect::<Vec<_>>(),
            vec![
                ("A".to_owned(), "B".to_owned()),
                ("C".to_owned(), "A".to_owned()),
            ]
        );
        assert_eq!(
            acyclic.dangling.iter().cloned().collect::<Vec<_>>(),
            vec![("D".to_owned(), "C".to_owned())]
        );

        // The committed control graph is itself acyclic, checked directly
        // rather than inferred from `add` returning `Ok`.
        assert!(acyclic.is_acyclic());
    }

    // INVARIANT: A — a self-loop is detected by the graph cycle detector and
    // rejected by the public registration path.
    // RED WHEN: the DFS gray-node check in visit() or the candidate-wide cycle
    // check in add() is removed.
    #[test]
    fn self_loop_is_rejected_by_add() {
        let mut graph = ProvenanceGraph::new();

        assert!(matches!(
            add(&mut graph, "A", &["A"]),
            Err(DomainError::InvalidParent)
        ));

        assert!(graph.nodes.is_empty());
        assert!(graph.edges.is_empty());
        assert!(graph.dangling.is_empty());
    }

    // INVARIANT: B — equivalent provenance records registered in genuinely
    // different orders produce identical canonical bytes and ancestry.
    //
    // Order is produced by the production BTreeMap (`nodes`, line 20) and
    // BTreeSets (`edges`/`dangling`, lines 21-22) Ord iteration; ancestors()
    // sorts explicitly at line 133. canonical_bytes() never sorts.
    // Ancestor element equality is byte equality here because the compared
    // elements are &str.
    // RED WHEN: BTreeMap/BTreeSet is replaced with HashMap/HashSet, or the
    // sort in ancestors() is removed.
    #[test]
    fn graph_is_byte_deterministic_across_registration_orders() {
        let (first, first_order) = build_in_order(&["A", "B", "C", "D"]);
        let (second, second_order) = build_in_order(&["D", "C", "B", "A"]);
        let (third, third_order) = build_in_order(&["B", "D", "A", "C"]);

        // The inputs genuinely differ.
        assert_ne!(first_order, second_order);
        assert_ne!(first_order, third_order);
        assert_ne!(second_order, third_order);

        // The canonical output does not.
        assert_eq!(canonical_bytes(&first), canonical_bytes(&second));
        assert_eq!(canonical_bytes(&first), canonical_bytes(&third));

        assert_eq!(
            first.nodes.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["A", "B", "C", "D"]
        );

        let first_edges: Vec<(String, String)> = first.edges.iter().cloned().collect();
        let second_edges: Vec<(String, String)> = second.edges.iter().cloned().collect();
        let third_edges: Vec<(String, String)> = third.edges.iter().cloned().collect();

        assert_eq!(first_edges, second_edges);
        assert_eq!(first_edges, third_edges);
        assert_eq!(
            first_edges,
            vec![
                ("A".to_owned(), "B".to_owned()),
                ("A".to_owned(), "C".to_owned()),
                ("B".to_owned(), "D".to_owned()),
                ("C".to_owned(), "D".to_owned()),
            ]
        );

        // A deliberately unsorted edge sequence: comparing it with the
        // production iteration proves the latter is ordered, not merely
        // repeated.
        let registration_derived_edges = vec![
            ("B".to_owned(), "D".to_owned()),
            ("C".to_owned(), "D".to_owned()),
            ("A".to_owned(), "C".to_owned()),
            ("A".to_owned(), "B".to_owned()),
        ];

        let mut sorted_edges = registration_derived_edges.clone();
        sorted_edges.sort();

        assert_eq!(second_edges, sorted_edges);
        assert_ne!(second_edges, registration_derived_edges);

        assert_eq!(
            first.dangling.iter().cloned().collect::<Vec<_>>(),
            vec![("missing".to_owned(), "D".to_owned())]
        );

        let first_ancestors = ancestor_ids(&first, "D");
        let second_ancestors = ancestor_ids(&second, "D");
        let third_ancestors = ancestor_ids(&third, "D");

        assert_eq!(first_ancestors, second_ancestors);
        assert_eq!(first_ancestors, third_ancestors);
        assert_eq!(first_ancestors, vec!["A", "B", "C"]);
    }

    // INVARIANT: C — unresolved parent references stay dangling, are excluded
    // from resolved edges and from ancestry, and resolve once the parent is
    // registered.
    // RED WHEN: the dangling.insert() branch in add() is removed, or the
    // resolved-edge insertion/removal in the resolution loop is removed.
    #[test]
    fn dangling_reference_is_retained_and_resolved_with_consistent_ancestry() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "child", &["missing-parent"])
            .expect("a child with an unregistered parent must be accepted");

        assert!(graph.edges.is_empty());
        assert_eq!(
            graph.dangling.iter().cloned().collect::<Vec<_>>(),
            vec![("missing-parent".to_owned(), "child".to_owned())]
        );
        assert_eq!(ancestor_ids(&graph, "child"), Vec::<String>::new());

        add(&mut graph, "missing-parent", &[])
            .expect("registering the missing parent must resolve its dangling edge");

        assert!(graph.dangling.is_empty());
        assert_eq!(
            graph.edges.iter().cloned().collect::<Vec<_>>(),
            vec![("missing-parent".to_owned(), "child".to_owned())]
        );
        assert_eq!(
            ancestor_ids(&graph, "child"),
            vec!["missing-parent".to_owned()]
        );
    }

    // INVARIANT: C — rejecting a cyclic candidate must not commit the dangling
    // references that candidate introduced.
    // RED WHEN: *self = candidate is moved before cycle validation, or the
    // error path mutates self instead of discarding the candidate.
    #[test]
    fn rejected_cycle_does_not_leave_new_dangling_references() {
        let mut graph = ProvenanceGraph::new();

        add(&mut graph, "A", &["B"]).expect("the initial unresolved parent must be retained");

        let nodes_before: Vec<String> = graph.nodes.keys().cloned().collect();
        let edges_before: Vec<(String, String)> = graph.edges.iter().cloned().collect();
        let dangling_before: Vec<(String, String)> = graph.dangling.iter().cloned().collect();

        // The pre-condition: exactly one dangling reference, B -> A.
        assert_eq!(dangling_before, vec![("B".to_owned(), "A".to_owned())]);

        // B -> A closes the cycle while missing -> B is a newly introduced
        // dangling reference that must not survive the rejected registration.
        assert!(matches!(
            add(&mut graph, "B", &["A", "missing"]),
            Err(DomainError::InvalidParent)
        ));

        assert_eq!(
            graph.nodes.keys().cloned().collect::<Vec<_>>(),
            nodes_before
        );
        assert_eq!(
            graph.edges.iter().cloned().collect::<Vec<_>>(),
            edges_before
        );
        assert_eq!(
            graph.dangling.iter().cloned().collect::<Vec<_>>(),
            dangling_before
        );
    }
}
