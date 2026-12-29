/// 逻辑规则结构扫描状态机，用于在 `DOMAIN-REGEX` 内部正确跳过转义与字符类中的括号和逗号。
#[derive(Default)]
struct LogicParenScanner {
    depth: usize,
    regex_entry_depth: Option<usize>,
    escaped: bool,
    char_class_depth: usize,
    class_start: bool,
    after_caret: bool,
}

enum ScanStep {
    Continue,
    SplitComma,
    Invalid,
}

impl LogicParenScanner {
    fn step(&mut self, text: &str, idx: usize, ch: char) -> ScanStep {
        if self.regex_entry_depth.is_some() {
            return self.step_regex(ch);
        }
        match ch {
            '(' => {
                self.depth += 1;
                let after = text.get(idx + ch.len_utf8()..).unwrap_or_default();
                if starts_with_domain_regex_rule(after) {
                    self.regex_entry_depth = Some(self.depth);
                }
                ScanStep::Continue
            }
            ')' => {
                let Some(next_depth) = self.depth.checked_sub(1) else {
                    return ScanStep::Invalid;
                };
                self.depth = next_depth;
                ScanStep::Continue
            }
            ',' if self.depth == 0 => ScanStep::SplitComma,
            _ => ScanStep::Continue,
        }
    }

    fn step_regex(&mut self, ch: char) -> ScanStep {
        if self.escaped {
            self.escaped = false;
            self.class_start = false;
            self.after_caret = false;
            return ScanStep::Continue;
        }

        if self.char_class_depth > 0 {
            match ch {
                '\\' => {
                    self.escaped = true;
                    self.class_start = false;
                    self.after_caret = false;
                }
                '^' if self.class_start => {
                    self.class_start = false;
                    self.after_caret = true;
                }
                ']' => {
                    if self.class_start || self.after_caret {
                        self.class_start = false;
                        self.after_caret = false;
                    } else {
                        self.char_class_depth -= 1;
                        self.class_start = false;
                        self.after_caret = false;
                    }
                }
                '[' => {
                    self.char_class_depth += 1;
                    self.class_start = true;
                    self.after_caret = false;
                }
                _ => {
                    self.class_start = false;
                    self.after_caret = false;
                }
            }
            return ScanStep::Continue;
        }

        match ch {
            '\\' => {
                self.escaped = true;
            }
            '[' => {
                self.char_class_depth = 1;
                self.class_start = true;
                self.after_caret = false;
            }
            '(' => {
                self.depth += 1;
            }
            ')' => {
                let Some(next_depth) = self.depth.checked_sub(1) else {
                    return ScanStep::Invalid;
                };
                self.depth = next_depth;
                if let Some(entry_depth) = self.regex_entry_depth
                    && self.depth < entry_depth
                {
                    self.regex_entry_depth = None;
                }
            }
            _ => {}
        }
        ScanStep::Continue
    }

    fn is_balanced(&self) -> bool {
        self.depth == 0
            && self.char_class_depth == 0
            && !self.escaped
            && self.regex_entry_depth.is_none()
    }
}

fn starts_with_domain_regex_rule(after_open_paren: &str) -> bool {
    let trimmed = after_open_paren.trim_start();
    let Some(prefix) = trimmed.get(..12) else {
        return false;
    };
    prefix.eq_ignore_ascii_case("DOMAIN-REGEX")
        && trimmed
            .get(12..)
            .is_some_and(|rest| rest.trim_start().starts_with(','))
}

/// 查找逻辑规则参数体起始左括号对应的右括号字节索引（跳过 `DOMAIN-REGEX` 内的字符类与转义）。
pub fn find_matching_paren(text: &str) -> Option<usize> {
    let mut scanner = LogicParenScanner::default();
    for (idx, ch) in text.char_indices() {
        match scanner.step(text, idx, ch) {
            ScanStep::Invalid => return None,
            ScanStep::Continue | ScanStep::SplitComma => {
                if ch == ')' && scanner.is_balanced() {
                    return Some(idx);
                }
            }
        }
    }
    None
}

/// 按顶层逗号拆分逻辑规则内部子规则列表（跳过嵌套括号与 `DOMAIN-REGEX` 内部逗号）。
pub fn split_top_level_sub_rules(inner: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut scanner = LogicParenScanner::default();
    let mut start = 0_usize;
    for (idx, ch) in inner.char_indices() {
        match scanner.step(inner, idx, ch) {
            ScanStep::Invalid => return None,
            ScanStep::SplitComma => {
                parts.push(inner[start..idx].trim());
                start = idx + 1;
            }
            ScanStep::Continue => {}
        }
    }
    if !scanner.is_balanced() {
        return None;
    }
    parts.push(inner[start..].trim());
    Some(parts)
}
