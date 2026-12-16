pub mod connection_reset;
pub mod dns;
pub mod elevation;
pub mod firewall;
pub mod socket_process;
pub mod tun;

#[cfg(unix)]
mod unix_tun;

#[cfg(target_os = "windows")]
pub mod uwp;

#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "desktop")]
pub mod secret;

#[cfg(feature = "desktop")]
pub use desktop::{
    ProcessJobGuard, allow_foreground_activation, is_dark_mode, open_url, pick_file,
    platform_name, primary_screen_size, set_auto_start, set_clipboard_text, set_proxy_bypass,
    set_system_proxy, show_error_dialog,
};
