pub fn stream_revision() -> crate::event::CoreRevision {
    super::stream_revision()
}

pub async fn stream_task_count() -> usize {
    super::stream_tasks().lock().await.len()
}
