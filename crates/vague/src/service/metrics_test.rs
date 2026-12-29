use super::*;

#[test]
fn total_client_memory_saturates() {
    assert_eq!(total_client_memory_bytes(10, 20), 30);
    assert_eq!(total_client_memory_bytes(u64::MAX, 10), u64::MAX);
}

#[test]
fn sampler_rejects_reentrant_call_and_resets_on_drop() {
    let sampler = ClientMetricsSampler::new();
    let guard = sampler.try_begin().expect("首次获取单飞锁应成功");
    assert!(sampler.try_begin().is_none(), "单飞锁持有期间应拒绝重入");
    assert!(sampler.sample_blocking().is_none(), "单飞锁持有期间应跳过采样");
    drop(guard);
    assert!(sampler.try_begin().is_some(), "Drop 后应释放单飞锁");
}
