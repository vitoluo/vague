/// Geosite 条目属性过滤条件（`@attr` 或 `@!attr`）。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct GeoSiteAttrFilter {
    pub name: String,
    pub negated: bool,
}

/// Geosite 查询键，包含标准化小写分组代码与属性过滤条件。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct GeoSiteQuery {
    pub code: String,
    pub attrs: Vec<GeoSiteAttrFilter>,
}
