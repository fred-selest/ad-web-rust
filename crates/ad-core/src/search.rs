//! Recherche rapide : fusion et classement des résultats de tous les domaines.

use crate::models::SearchHit;

fn score(query: &str, label: &str, subtitle: &str) -> u8 {
    let q = query.trim().to_ascii_lowercase();
    let l = label.to_ascii_lowercase();
    let s = subtitle.to_ascii_lowercase();
    if q.is_empty() {
        return 0;
    }
    if l == q || s == q {
        100
    } else if l.starts_with(&q) {
        80
    } else if l.split_whitespace().any(|w| w.starts_with(&q)) {
        60
    } else if l.contains(&q) {
        40
    } else if s.contains(&q) {
        20
    } else {
        0
    }
}

pub fn rank_hits(query: &str, hits: Vec<SearchHit>) -> Vec<SearchHit> {
    let mut scored: Vec<(u8, SearchHit)> = hits
        .into_iter()
        .filter(|h| score(query, &h.label, &h.subtitle) > 0)
        .map(|h| {
            let s = score(query, &h.label, &h.subtitle);
            (s, h)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| {
        a.1.kind.cmp(&b.1.kind).then_with(|| a.1.label.cmp(&b.1.label))
    }));
    let mut seen = std::collections::HashSet::new();
    scored
        .into_iter()
        .filter_map(|(_, h)| {
            let key = (h.kind as u8, h.id.clone(), h.domain.clone());
            seen.insert(key).then_some(h)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::HitKind;

    fn hit(kind: HitKind, id: &str, label: &str, domain: &str) -> SearchHit {
        SearchHit { kind, id: id.into(), label: label.into(), subtitle: String::new(), domain: domain.into() }
    }

    #[test]
    fn exact_and_prefix_ranked_first() {
        let hits = vec![
            hit(HitKind::User, "2", "Jean Martin", "a.local"),
            hit(HitKind::User, "1", "Jean", "a.local"),
            hit(HitKind::Group, "3", "Team Jean", "a.local"),
        ];
        let ranked = rank_hits("jean", hits);
        assert_eq!(ranked[0].id, "1");
        assert_eq!(ranked.len(), 3);
    }

    #[test]
    fn deduplicates_across_domains_and_ignores_non_matches() {
        let hits = vec![
            hit(HitKind::User, "1", "jdupont", "a.local"),
            hit(HitKind::User, "1", "jdupont", "a.local"),
            hit(HitKind::Computer, "9", "SRV-SQL", "a.local"),
        ];
        let ranked = rank_hits("jdu", hits);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].domain, "a.local");
    }
}
