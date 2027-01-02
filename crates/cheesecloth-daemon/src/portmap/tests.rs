use super::*;

#[tokio::test]
async fn port_zero_is_not_mapped() {
    let maps = PortMaps::start(0, 0, ExternalPorts::random());
    assert!(maps.wg.is_none() && maps.control.is_none());
    assert_eq!((maps.wg(), maps.control()), (None, None));
    assert!(maps.views().is_empty());
    tokio::time::timeout(std::time::Duration::from_millis(100), maps.stop())
        .await
        .expect("nothing to release");
}

#[test]
fn external_ports_are_random_and_differ() {
    let all: Vec<ExternalPorts> = (0..100).map(|_| ExternalPorts::random()).collect();
    for p in &all {
        assert_ne!(p.wireguard, p.control);
        assert!(
            p.wireguard.get() >= 1024 && p.control.get() >= 1024,
            "{p:?}"
        );
    }
    assert!(all.iter().any(|p| *p != all[0]));
}
