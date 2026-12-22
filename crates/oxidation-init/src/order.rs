//! Stable topological ordering of service declarations.

use crate::spec::ServiceSpec;
use std::collections::{BTreeSet, HashMap};

/// Per-service ordering dependencies (indices into `services`): a service
/// waits for everything in its `requires`/`after`/`wants`, plus every service
/// whose `before` names it. Unknown names are ignored except in `requires`,
/// which must exist.
pub(crate) fn dependency_edges(services: &[ServiceSpec]) -> Result<Vec<BTreeSet<usize>>, String> {
    let mut by_name = HashMap::new();
    for (index, service) in services.iter().enumerate() {
        if by_name.insert(service.name.as_str(), index).is_some() {
            return Err(format!("duplicate service name {:?}", service.name));
        }
    }

    let mut dependencies = vec![BTreeSet::new(); services.len()];
    for (index, service) in services.iter().enumerate() {
        for required in &service.requires {
            if !by_name.contains_key(required.as_str()) {
                return Err(format!(
                    "service {:?} requires missing service {required:?}",
                    service.name
                ));
            }
        }
        for name in service
            .requires
            .iter()
            .chain(&service.after)
            .chain(&service.wants)
        {
            if let Some(&dependency) = by_name.get(name.as_str()) {
                dependencies[index].insert(dependency);
            }
        }
        for name in &service.before {
            if let Some(&dependent) = by_name.get(name.as_str()) {
                dependencies[dependent].insert(index);
            }
        }
    }
    Ok(dependencies)
}

/// Return declaration indices, choosing the earliest declaration whenever
/// multiple services are eligible to start.
pub fn start_order(services: &[ServiceSpec]) -> Result<Vec<usize>, String> {
    let mut dependencies = dependency_edges(services)?;
    let mut dependents = vec![Vec::new(); services.len()];
    for (index, edges) in dependencies.iter().enumerate() {
        for &dependency in edges {
            dependents[dependency].push(index);
        }
    }

    let mut ready: BTreeSet<_> = (0..services.len())
        .filter(|&index| dependencies[index].is_empty())
        .collect();
    let mut order = Vec::with_capacity(services.len());
    while let Some(index) = ready.pop_first() {
        order.push(index);
        for &dependent in &dependents[index] {
            dependencies[dependent].remove(&index);
            if dependencies[dependent].is_empty() {
                ready.insert(dependent);
            }
        }
    }
    if order.len() == services.len() {
        return Ok(order);
    }

    // Every remaining node has a remaining dependency. Following one per node
    // eventually repeats a node, identifying a cycle without including its tail.
    let mut current = dependencies
        .iter()
        .position(|edges| !edges.is_empty())
        .unwrap();
    let mut path = Vec::<usize>::new();
    let mut visited = HashMap::new();
    let cycle_start = loop {
        if let Some(first_visit) = visited.insert(current, path.len()) {
            break first_visit;
        }
        path.push(current);
        current = *dependencies[current].first().unwrap();
    };
    let cycle = path[cycle_start..]
        .iter()
        .copied()
        .chain(std::iter::once(current))
        .map(|index| services[index].name.as_str())
        .collect::<Vec<_>>()
        .join(" -> ");
    Err(format!("service dependency cycle: {cycle}"))
}

pub fn stop_order(services: &[ServiceSpec]) -> Result<Vec<usize>, String> {
    let mut order = start_order(services)?;
    order.reverse();
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::parse;

    #[test]
    fn dependency_chain_and_reverse_stop_order() {
        let services = parse("c[after=b]:cmd;b[requires=a,wants=a]:cmd;a:cmd").unwrap();
        assert_eq!(start_order(&services).unwrap(), [2, 1, 0]);
        assert_eq!(stop_order(&services).unwrap(), [0, 1, 2]);
    }

    #[test]
    fn before_orders_the_named_service_after_this_one() {
        let services = parse("web:cmd;db[before=web]:cmd;cache[before=web+ghost]:cmd").unwrap();
        assert_eq!(start_order(&services).unwrap(), [1, 2, 0]);
        let cycle = parse("a[before=b]:cmd;b[before=a]:cmd").unwrap();
        assert_eq!(
            start_order(&cycle).unwrap_err(),
            "service dependency cycle: a -> b -> a"
        );
    }

    #[test]
    fn missing_dependencies() {
        let optional = parse("a[wants=b,after=c]:cmd").unwrap();
        assert_eq!(start_order(&optional).unwrap(), [0]);
        let required = parse("a[requires=b]:cmd").unwrap();
        assert!(start_order(&required)
            .unwrap_err()
            .contains("missing service \"b\""));
    }

    #[test]
    fn cycle_names_the_members() {
        let services = parse("tail[after=a]:cmd;a[after=b]:cmd;b[after=a]:cmd").unwrap();
        assert_eq!(
            start_order(&services).unwrap_err(),
            "service dependency cycle: a -> b -> a"
        );
    }

    #[test]
    fn independent_services_preserve_declaration_order() {
        let services = parse("c:cmd;a:cmd;b:cmd").unwrap();
        assert_eq!(start_order(&services).unwrap(), [0, 1, 2]);
    }
}
