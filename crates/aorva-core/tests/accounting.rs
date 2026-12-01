use aorva_core::*;
use std::sync::{Arc, Mutex};
fn b(e: u64, d: u64) -> Budget {
    Budget::new(e, d).unwrap()
}
fn r(e: u64, d: u64) -> Request {
    Request {
        cap: b(e, d),
        config: "example".into(),
    }
}
#[test]
fn decimal() {
    assert_eq!(
        Budget::from_decimal("1.0000000001", "0.0000000000000000001", true)
            .unwrap()
            .units(),
        (1_000_000_001, 1)
    );
    assert_eq!(
        Budget::from_decimal("1.0000000001", "0.1", false)
            .unwrap()
            .units(),
        (1_000_000_000, 100_000_000_000_000_000)
    );
    for s in ["-1", "NaN", "inf", "1e2", "1.", "18446744073709551616"] {
        assert!(Budget::from_decimal(s, "0", true).is_err());
    }
    assert!(Budget::from_decimal("0", "1", true).is_err());
}
#[test]
fn exact_and_duplicate() {
    let mut d = Domain::new(b(10, 10));
    assert_eq!(d.reserve("a", r(10, 10)), Ok(State::Reserved));
    assert_eq!(d.reserve("a", r(10, 10)), Ok(State::Reserved));
    assert_eq!(d.reserve("a", r(9, 10)), Err(Error::Conflict));
    assert!(d.reserve("b", r(1, 0)).is_err());
    assert!(d.reserve("c", r(0, 1)).is_err());
    assert!(d.invariant());
}
#[test]
fn cancellation_and_charge() {
    let mut d = Domain::new(b(10, 10));
    d.reserve("a", r(4, 4)).unwrap();
    d.cancel("a").unwrap();
    assert!(d.start("a").is_err());
    d.reserve("b", r(5, 5)).unwrap();
    d.start("b").unwrap();
    assert!(d.cancel("b").is_err());
    d.reconcile("b", b(1, 1)).unwrap();
    assert_eq!(d.totals(), (b(5, 5), Budget::ZERO));
    assert!(d.invariant());
}
#[test]
fn incident() {
    let mut d = Domain::new(b(10, 10));
    d.reserve("a", r(4, 4)).unwrap();
    d.reserve("b", r(2, 2)).unwrap();
    d.start("a").unwrap();
    assert_eq!(d.reconcile("a", b(5, 4)), Err(Error::OverCap));
    assert!(d.frozen());
    assert_eq!(d.state("a"), Ok(State::Uncertain));
    assert!(d.start("b").is_err());
    assert!(d.cancel("a").is_err());
    d.charge_uncertain("a").unwrap();
    assert!(d.invariant());
}
#[test]
fn concurrent_reference() {
    let domain = Arc::new(Mutex::new(Domain::new(b(10, 10))));
    let handles: Vec<_> = (0..100)
        .map(|i| {
            let d = domain.clone();
            std::thread::spawn(move || d.lock().unwrap().reserve(&i.to_string(), r(1, 1)).is_ok())
        })
        .collect();
    let accepted = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|v| *v)
        .count();
    assert_eq!(accepted, 10);
    assert!(domain.lock().unwrap().invariant());
}
