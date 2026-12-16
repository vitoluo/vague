use std::path::Path;

use super::unix_app_root_from_home;

#[test]
fn unix_app_root_uses_config_vague_directory() {
    assert_eq!(
        unix_app_root_from_home(Path::new("/home/example")),
        Path::new("/home/example/.config/vague")
    );
}
