use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
struct DomainTrieNode {
    exact: bool,
    subtree: bool,
    strict_children: bool,
    wildcard_child: Option<Box<DomainTrieNode>>,
    children: HashMap<String, DomainTrieNode>,
}

/// 反转标签域名字典树，支持精确、后缀、`+.`、`.`、`*.` 与中段单级通配符匹配。
#[derive(Clone, Debug, Default)]
pub struct DomainTrie {
    root: DomainTrieNode,
    entry_count: usize,
}

impl DomainTrie {
    /// 创建空域名字典树。
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回字典树已插入的有效规则条目数。
    pub fn len(&self) -> usize {
        self.entry_count
    }

    /// 返回字典树是否为空。
    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// 插入精确匹配域名（`DOMAIN`）。
    pub fn insert_exact(&mut self, domain: &str) {
        let Some(labels) = split_reversed_labels(domain) else {
            return;
        };
        let mut node = &mut self.root;
        for label in labels {
            node = node.children.entry(label).or_default();
        }
        node.exact = true;
        self.entry_count += 1;
    }

    /// 插入后缀匹配域名（`DOMAIN-SUFFIX`，匹配自身及所有子域）。
    pub fn insert_suffix(&mut self, domain: &str) {
        let Some(labels) = split_reversed_labels(domain) else {
            return;
        };
        let mut node = &mut self.root;
        for label in labels {
            node = node.children.entry(label).or_default();
        }
        node.exact = true;
        node.subtree = true;
        self.entry_count += 1;
    }

    /// 插入 Clash `domain` 规则集模式串（支持精确、`+.domain`、`.domain`、`*.domain` 与中段 `*`）。
    pub fn insert_pattern(&mut self, pattern: &str) {
        let norm = normalize_domain_str(pattern);
        if norm.is_empty() {
            return;
        }
        if norm == "+" || norm == "+." || norm == "." {
            self.root.subtree = true;
            self.entry_count += 1;
            return;
        }
        if let Some(rest) = norm.strip_prefix("+.") {
            self.insert_suffix(rest);
            return;
        }
        if let Some(rest) = norm.strip_prefix('.') {
            let Some(labels) = split_reversed_labels(rest) else {
                return;
            };
            let mut node = &mut self.root;
            for label in labels {
                node = node.children.entry(label).or_default();
            }
            node.strict_children = true;
            self.entry_count += 1;
            return;
        }

        let Some(labels) = split_reversed_labels(norm) else {
            return;
        };
        let mut node = &mut self.root;
        for label in labels {
            if label == "*" {
                node = node
                    .wildcard_child
                    .get_or_insert_with(|| Box::new(DomainTrieNode::default()));
            } else {
                node = node.children.entry(label).or_default();
            }
        }
        node.exact = true;
        self.entry_count += 1;
    }

    /// 判断目标域名是否命中。
    pub fn matches(&self, domain: &str) -> bool {
        let Some(labels) = split_reversed_labels(domain) else {
            return false;
        };
        matches_trie_node(&self.root, &labels)
    }
}

fn matches_trie_node(node: &DomainTrieNode, rev_labels: &[String]) -> bool {
    if node.subtree {
        return true;
    }
    let Some((first_label, rest_labels)) = rev_labels.split_first() else {
        return node.exact;
    };
    if node.strict_children {
        return true;
    }
    if let Some(child) = node.children.get(first_label)
        && matches_trie_node(child, rest_labels)
    {
        return true;
    }
    if let Some(wildcard) = &node.wildcard_child
        && matches_trie_node(wildcard, rest_labels)
    {
        return true;
    }
    false
}

pub(super) fn normalize_domain_str(domain: &str) -> &str {
    domain.trim().trim_end_matches('.')
}

fn split_reversed_labels(domain: &str) -> Option<Vec<String>> {
    let norm = normalize_domain_str(domain);
    if norm.is_empty() {
        return None;
    }
    let mut labels: Vec<String> = norm
        .split('.')
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if labels.is_empty() {
        return None;
    }
    labels.reverse();
    Some(labels)
}
