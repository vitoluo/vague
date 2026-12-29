use super::sid_words;

#[test]
fn sid_word_storage_preserves_each_entry_byte_order() {
    let first = vec![1, 2, 3, 4, 5, 6, 7, 8];
    let second = vec![9, 10, 11, 12, 13, 14, 15, 16];
    let first_words = sid_words(&first);
    let second_words = sid_words(&second);

    assert_eq!(
        first_words
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<_>>(),
        first
    );
    assert_eq!(
        second_words
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<_>>(),
        second
    );
}
