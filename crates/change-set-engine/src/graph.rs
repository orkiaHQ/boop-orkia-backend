//! Graph primitives over artifact keys: connected components (which artifacts
//! form one change set) and a topological review order (which PR to read first).
//! Both are deterministic — ties break on a caller-supplied ordering key.

use std::collections::{BTreeMap, HashMap};

/// Group `nodes` into connected components under the undirected `pairs`. Each
/// component is sorted; components are returned in a stable order. Union-find
/// keeps this near-linear, so it scales to an org's full PR set.
pub fn components(nodes: &[String], pairs: &[(String, String)]) -> Vec<Vec<String>> {
    let index: HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, k)| (k.as_str(), i))
        .collect();
    let mut parent: Vec<usize> = (0..nodes.len()).collect();
    for (a, b) in pairs {
        if let (Some(&ia), Some(&ib)) = (index.get(a.as_str()), index.get(b.as_str())) {
            let (ra, rb) = (find(&mut parent, ia), find(&mut parent, ib));
            if ra != rb {
                parent[ra] = rb;
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for (i, node) in nodes.iter().enumerate() {
        let root = find(&mut parent, i);
        groups.entry(root).or_default().push(node.clone());
    }
    groups
        .into_values()
        .map(|mut v| {
            v.sort();
            v
        })
        .collect()
}

fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        let grandparent = parent[parent[x]];
        parent[x] = grandparent;
        x = grandparent;
    }
    x
}

/// Review order for `members` under directed `deps` (`from` is a prerequisite of
/// `to`). Kahn's algorithm; nodes that are otherwise free, and any left in a
/// cycle, fall back to ascending `rank` (e.g. creation time) then key.
pub fn topo_order(
    members: &[String],
    deps: &[(String, String)],
    rank: &HashMap<String, i64>,
) -> Vec<String> {
    let set: std::collections::HashSet<&str> = members.iter().map(String::as_str).collect();
    let mut indegree: HashMap<&str, usize> = members.iter().map(|m| (m.as_str(), 0)).collect();
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for (from, to) in deps {
        if set.contains(from.as_str()) && set.contains(to.as_str()) && from != to {
            adj.entry(from).or_default().push(to);
            *indegree.entry(to.as_str()).or_insert(0) += 1;
        }
    }

    let key = |m: &str| (rank.get(m).copied().unwrap_or(i64::MAX), m.to_owned());
    let mut ready: Vec<&str> = members
        .iter()
        .map(String::as_str)
        .filter(|m| indegree.get(m).copied().unwrap_or(0) == 0)
        .collect();
    // Kept sorted descending so `pop()` always yields the smallest key next.
    ready.sort_by_key(|m| std::cmp::Reverse(key(m)));

    let mut order = Vec::with_capacity(members.len());
    let mut placed = std::collections::HashSet::new();
    while let Some(node) = ready.pop() {
        if !placed.insert(node) {
            continue;
        }
        order.push(node.to_owned());
        for &next in adj.get(node).into_iter().flatten() {
            let entry = indegree.entry(next).or_insert(0);
            *entry = entry.saturating_sub(1);
            if *entry == 0 {
                ready.push(next);
            }
        }
        ready.sort_by_key(|m| std::cmp::Reverse(key(m)));
    }

    // Anything left sat in a cycle; append deterministically.
    let mut leftover: Vec<&str> = members
        .iter()
        .map(String::as_str)
        .filter(|m| !placed.contains(m))
        .collect();
    leftover.sort_by_key(|m| key(m));
    order.extend(leftover.into_iter().map(str::to_owned));
    order
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_disconnected_nodes() {
        let nodes = vec!["a".into(), "b".into(), "c".into()];
        let comps = components(&nodes, &[("a".into(), "b".into())]);
        assert_eq!(comps.len(), 2);
        assert!(comps.contains(&vec!["a".to_owned(), "b".to_owned()]));
        assert!(comps.contains(&vec!["c".to_owned()]));
    }

    #[test]
    fn orders_prerequisite_before_dependent() {
        let members: Vec<String> = vec!["p1".into(), "p2".into(), "p3".into()];
        let deps = vec![("p1".into(), "p2".into()), ("p2".into(), "p3".into())];
        let rank: HashMap<String, i64> = HashMap::new();
        assert_eq!(topo_order(&members, &deps, &rank), vec!["p1", "p2", "p3"]);
    }

    #[test]
    fn free_nodes_fall_back_to_rank() {
        let members: Vec<String> = vec!["late".into(), "early".into()];
        let rank: HashMap<String, i64> = [("early".to_owned(), 1), ("late".to_owned(), 2)]
            .into_iter()
            .collect();
        assert_eq!(topo_order(&members, &[], &rank), vec!["early", "late"]);
    }
}
