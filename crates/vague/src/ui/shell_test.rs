use super::{MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, resolve_initial_window_size};

#[test]
fn uses_half_screen_only_when_both_dimensions_exceed_minimum() {
    assert_eq!(resolve_initial_window_size((2560.0, 1440.0)), (1280.0, 720.0));
    assert_eq!(
        resolve_initial_window_size((1920.0, 1080.0)),
        (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)
    );
    assert_eq!(
        resolve_initial_window_size((1600.0, 1400.0)),
        (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)
    );
    assert_eq!(
        resolve_initial_window_size((1800.0, 1200.0)),
        (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)
    );
    assert_eq!(
        resolve_initial_window_size((1800.0, 1400.0)),
        (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)
    );
}
