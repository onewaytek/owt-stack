//! The permit timeout in a process of its own: `set_concurrency` and
//! `set_permit_timeout` only take effect before the first check, and the other tests
//! share one semaphore.

use owt_auth::password;
use std::time::{Duration, Instant};

/// One permit, a short timeout: while a long check holds the permit, another fails
/// with `Busy` after the timeout instead of queueing behind it, and once the permit
/// is free checks run as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saturated_hasher_fails_fast_with_busy() {
    assert!(password::set_concurrency(1));
    assert!(password::set_permit_timeout(Duration::from_millis(100)));
    assert!(
        !password::set_permit_timeout(Duration::from_secs(5)),
        "a second setting changes nothing"
    );
    let stored = password::hash("correct horse").await.unwrap();

    // A hash at every cost ceiling, checked with a password NFKC changes (`ﬁ`), so the
    // check runs twice on the one permit: it holds the only permit for most of a second
    // or more (it matches nothing; the output is not its own).
    let slow = format!(
        "$argon2id$v=19$m={},t={},p={}$c29tZXNhbHRzb21lc2FsdA$\
         AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        password::MAX_M_COST,
        password::MAX_T_COST,
        password::MAX_P_COST
    );
    let holder = tokio::spawn(async move {
        let began = Instant::now();
        let checked = password::verify("\u{fb01}guess", &slow).await;
        eprintln!("the slow check took {:?}", began.elapsed());
        checked
    });
    // Let it take the permit (it takes it at once; the check then holds it for
    // hundreds of milliseconds even on a fast machine).
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Both waiters start together, so both give up 100 ms later, at about 150 ms,
    // well inside the long check: no answer depends on how fast argon2 runs here.
    let began = Instant::now();
    let (checked, hashed) = tokio::join!(
        password::verify("correct horse", &stored),
        password::hash("x")
    );
    let waited = began.elapsed();
    assert!(
        !holder.is_finished(),
        "the long check ended before the busy answers, so nothing was saturated"
    );
    assert_eq!(checked, Err(password::Busy));
    assert!(hashed.unwrap_err().is::<password::Busy>());
    assert!(
        waited >= Duration::from_millis(100),
        "gave up after {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(2),
        "waited {waited:?}, not 100 ms"
    );

    assert_eq!(holder.await.unwrap(), Ok(false));
    // Free again: an ordinary check is unchanged.
    assert_eq!(password::verify("correct horse", &stored).await, Ok(true));
    assert_eq!(password::verify("wrong", &stored).await, Ok(false));
}
