use std::net::IpAddr;

use ipnet::IpNet;

/// 排序合并后的非重叠 IPv4/IPv6 闭区间集合，支持 `O(log N)` 二分查找。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IpRangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    entry_count: usize,
}

impl IpRangeSet {
    /// 判断给定 IP 是否落入任意区间。
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => {
                let target = u32::from(addr);
                let idx = self.v4.partition_point(|&(start, _)| start <= target);
                idx.checked_sub(1)
                    .and_then(|prev| self.v4.get(prev))
                    .is_some_and(|&(_, end)| end >= target)
            }
            IpAddr::V6(addr) => {
                let target = u128::from(addr);
                let idx = self.v6.partition_point(|&(start, _)| start <= target);
                idx.checked_sub(1)
                    .and_then(|prev| self.v6.get(prev))
                    .is_some_and(|&(_, end)| end >= target)
            }
        }
    }

    /// 返回构建时纳入的原始 CIDR 条目数。
    pub fn len(&self) -> usize {
        self.entry_count
    }

    /// 返回集合是否为空。
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

/// `IpRangeSet` 增量构建器，负责区间归并与去重。
#[derive(Default)]
pub struct IpRangeSetBuilder {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    entry_count: usize,
}

impl IpRangeSetBuilder {
    /// 创建空构建器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 插入一条 `IpNet` 网段。
    pub fn insert_net(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => {
                self.v4
                    .push((u32::from(v4.network()), u32::from(v4.broadcast())));
            }
            IpNet::V6(v6) => {
                self.v6
                    .push((u128::from(v6.network()), u128::from(v6.broadcast())));
            }
        }
        self.entry_count += 1;
    }

    /// 完成排序与区间合并，返回不可变 `IpRangeSet`。
    pub fn finish(mut self) -> IpRangeSet {
        merge_ranges(&mut self.v4, |start, end| start <= end.saturating_add(1));
        merge_ranges(&mut self.v6, |start, end| start <= end.saturating_add(1));
        IpRangeSet {
            v4: self.v4,
            v6: self.v6,
            entry_count: self.entry_count,
        }
    }
}

fn merge_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, adjacent: impl Fn(T, T) -> bool) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges.drain(..) {
        if let Some(last) = merged.last_mut()
            && adjacent(start, last.1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    *ranges = merged;
}
