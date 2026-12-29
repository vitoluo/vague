// 应用图标与托盘 RGBA 像素资产：先查静态嵌入高频图标，未命中再回退 gpui-kit 默认资产。

use std::borrow::Cow;

use gpui_kit::assets::{Assets as FallbackAssets, icon_assets};
use gpui_kit::{AssetSource, Result, SharedString};

icon_assets!(
    BundledIcons,
    [
        Activity,
        ArrowDown,
        ArrowUp,
        ArrowUpDown,
        Check,
        ChevronDown,
        ChevronRight,
        ChevronUp,
        CircleAlert,
        CircleCheck,
        CircleQuestionMark,
        CircleX,
        Clock,
        Copy,
        Download,
        Ellipsis,
        ExternalLink,
        Eye,
        FileText,
        FolderOpen,
        Globe,
        GripVertical,
        House,
        Info,
        List,
        LoaderCircle,
        Minus,
        Monitor,
        Moon,
        Network,
        Pause,
        Pencil,
        Play,
        Plus,
        Power,
        RefreshCw,
        RotateCw,
        ScrollText,
        Search,
        Server,
        Settings,
        Shield,
        SlidersHorizontal,
        SquarePen,
        Sun,
        Terminal,
        Trash,
        TriangleAlert,
        Upload,
        Wifi,
        WindowClose,
        WindowMaximize,
        WindowMinimize,
        WindowRestore,
        X,
        Zap,
    ]
);

/// 组合静态高频图标与 gpui-kit 默认资产源，规避 Windows 下部分默认图标缺失。
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Some(bytes) = BundledIcons.load(path)? {
            return Ok(Some(bytes));
        }
        FallbackAssets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = BundledIcons.list(path)?;
        items.extend(FallbackAssets.list(path)?);
        Ok(items)
    }
}

/// 托盘图标边长（与 icons/gen-icons.py 输出的 64×64 RGBA8 保持一致）。
pub(crate) const TRAY_ICON_SIZE: u32 = 64;

const TRAY_GRAY: &[u8] = include_bytes!("../../../../assets/icons/gray.rgba");
const TRAY_GREEN: &[u8] = include_bytes!("../../../../assets/icons/green.rgba");
const TRAY_BLUE: &[u8] = include_bytes!("../../../../assets/icons/blue.rgba");
const TRAY_WHITE: &[u8] = include_bytes!("../../../../assets/icons/white.rgba");

/// 根据系统代理与 TUN 状态返回对应的 64×64 RGBA8 托盘图标字节。
pub(crate) fn tray_icon_bytes(system_proxy: bool, tun_proxy: bool) -> &'static [u8] {
    match (system_proxy, tun_proxy) {
        (true, true) => TRAY_WHITE,
        (true, false) => TRAY_GREEN,
        (false, true) => TRAY_BLUE,
        (false, false) => TRAY_GRAY,
    }
}
