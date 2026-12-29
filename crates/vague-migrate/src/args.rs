// 严格解析 vague-migrate 命令行参数。

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

/// 迁移参数；`data_dir` 为应用数据根（即 `data/` 的父目录，与 `vague-core` 的 `--data-dir` 区分）。
pub(crate) struct MigrateArgs {
    pub(crate) data_dir: PathBuf,
}

/// 严格解析 `--data-dir <path>`，拒收未知、重复或空参数。
pub(crate) fn parse_from<I>(arguments: I) -> Result<MigrateArgs, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut data_dir: Option<PathBuf> = None;
    let mut iter = arguments.into_iter();
    while let Some(option) = iter.next() {
        if option != OsStr::new("--data-dir") {
            return Err(format!("存在未知参数：{}", option.to_string_lossy()));
        }
        if data_dir.is_some() {
            return Err("参数 --data-dir 重复".to_string());
        }
        let value = iter
            .next()
            .ok_or_else(|| "参数 --data-dir 缺少路径值".to_string())?;
        if value.is_empty() {
            return Err("参数 --data-dir 路径不能为空".to_string());
        }
        data_dir = Some(PathBuf::from(value));
    }
    let data_dir = data_dir.ok_or_else(|| "缺少必填参数 --data-dir".to_string())?;
    Ok(MigrateArgs { data_dir })
}
