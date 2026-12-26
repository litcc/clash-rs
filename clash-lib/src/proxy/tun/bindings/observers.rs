use std::{panic::AssertUnwindSafe, sync::Arc};

use futures::FutureExt;
use tokio::{sync::watch, task::JoinHandle};
use tokio_util::task::AbortOnDropHandle;
use tracing::warn;

pub(crate) trait NetworkObserver<S>: Clone + Send + 'static {
    fn observe(&mut self, snapshot: &S) -> impl Future<Output = ()> + Send;
}

/// Both subscribers track their own position in the same single-slot channel.
/// On retirement, diagnostics stop but DNS drains the last change for requests
/// that still use the old resolver.
pub(super) struct BindingObservers<S> {
    updates: watch::Sender<Option<Arc<S>>>,
    dns: Option<JoinHandle<()>>,
    diagnostics: Option<AbortOnDropHandle<()>>,
}

impl<S> Default for BindingObservers<S> {
    fn default() -> Self {
        Self {
            updates: watch::Sender::new(None),
            dns: None,
            diagnostics: None,
        }
    }
}

impl<S: Send + Sync + 'static> BindingObservers<S> {
    pub(super) fn publish(
        &mut self,
        snapshot: S,
        dns: &impl NetworkObserver<S>,
        diagnostics: &impl NetworkObserver<S>,
    ) {
        if self.dns.as_ref().is_none_or(JoinHandle::is_finished) {
            self.dns =
                Some(tokio::spawn(observe(dns.clone(), self.updates.subscribe())));
        }
        if self
            .diagnostics
            .as_ref()
            .is_none_or(AbortOnDropHandle::is_finished)
        {
            self.diagnostics = Some(AbortOnDropHandle::new(tokio::spawn(observe(
                diagnostics.clone(),
                self.updates.subscribe(),
            ))));
        }
        self.updates.send_replace(Some(Arc::new(snapshot)));
    }

    #[cfg(all(test, not(target_os = "freebsd")))]
    pub(super) fn started(&self) -> bool {
        self.dns.is_some() || self.diagnostics.is_some()
    }
}

async fn observe<S>(
    mut observer: impl NetworkObserver<S>,
    mut changes: watch::Receiver<Option<Arc<S>>>,
) {
    while changes.changed().await.is_ok() {
        // Release the read lock before entering either observer.
        let snapshot = changes.borrow_and_update().clone();
        let Some(snapshot) = snapshot else { continue };
        // Retry a failed final update once, even if the host has retired.
        for attempt in 1..=2 {
            let run = async { observer.observe(&snapshot).await };
            if AssertUnwindSafe(run).catch_unwind().await.is_ok() {
                break;
            }
            warn!(
                attempt,
                observer = std::any::type_name_of_val(&observer),
                "TUN binding observer panicked"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;
    use std::time::Duration;
    use tokio::{sync::mpsc, time::timeout};

    #[derive(Clone)]
    struct Gated(mpsc::Sender<(u32, tokio::sync::oneshot::Sender<()>)>);

    impl NetworkObserver<u32> for Gated {
        async fn observe(&mut self, &snapshot: &u32) {
            let (release, wait) = tokio::sync::oneshot::channel();
            if self.0.send((snapshot, release)).await.is_ok() {
                let _ = wait.await;
            }
        }
    }

    #[tokio::test]
    async fn subscriptions_coalesce_independently_and_deliver_the_last_snapshot()
    -> anyhow::Result<()> {
        timeout(Duration::from_secs(3), async {
            let (dns, mut resets) = mpsc::channel(1);
            let (diagnostics, mut logs) = mpsc::channel(1);
            let (dns, diagnostics) = (Gated(dns), Gated(diagnostics));
            let mut subscriptions = BindingObservers::default();
            let mut publish =
                |value| subscriptions.publish(value, &dns, &diagnostics);
            publish(1);
            let (first, allow_dns) = resets.recv().await.context("no DNS reset")?;
            assert_eq!(first, 1);
            for i in 1..32 {
                let (logged, release) =
                    logs.recv().await.context("no diagnostic")?;
                assert_eq!(logged, i);
                publish(i + 1);
                assert!(release.send(()).is_ok());
            }
            let (logged, allow_log) = logs.recv().await.context("no diagnostic")?;
            assert_eq!(logged, 32);
            assert!(resets.is_empty());
            assert!(allow_dns.send(()).is_ok());
            let (last, done) = resets.recv().await.context("no final reset")?;
            assert_eq!(last, 32);
            assert!(done.send(()).is_ok());
            publish(33);
            let (next, pending) = resets.recv().await.context("no next reset")?;
            assert_eq!(next, 33);
            assert!(logs.is_empty());
            assert!(allow_log.send(()).is_ok());
            let (last, mut logging) =
                logs.recv().await.context("no final diagnostic")?;
            assert_eq!(last, 33);
            publish(34);
            drop((subscriptions, dns, diagnostics));
            logging.closed().await;
            assert!(pending.send(()).is_ok());
            let (final_reset, complete) =
                resets.recv().await.context("lost last reset")?;
            assert_eq!(final_reset, 34);
            assert!(complete.send(()).is_ok());
            assert!(resets.recv().await.is_none());
            assert!(logs.recv().await.is_none());
            anyhow::Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn dropping_before_the_first_poll_still_resets_dns() -> anyhow::Result<()>
    {
        let (dns, mut resets) = mpsc::channel(1);
        let (diagnostics, mut logs) = mpsc::channel(1);
        let mut observers = BindingObservers::default();
        observers.publish(7, &Gated(dns), &Gated(diagnostics));
        drop(observers);
        timeout(Duration::from_secs(3), async {
            let (snapshot, complete) = resets.recv().await.context("lost reset")?;
            assert_eq!(snapshot, 7);
            assert!(complete.send(()).is_ok());
            assert!(resets.recv().await.is_none());
            assert!(logs.recv().await.is_none());
            anyhow::Ok(())
        })
        .await?
    }

    #[cfg(panic = "unwind")]
    #[tokio::test]
    async fn a_panicking_reset_is_retried_and_later_updates_still_run()
    -> anyhow::Result<()> {
        #[derive(Clone)]
        struct FailOnce(mpsc::UnboundedSender<u32>, bool);

        impl NetworkObserver<u32> for FailOnce {
            async fn observe(&mut self, &snapshot: &u32) {
                if std::mem::take(&mut self.1) {
                    panic!("injected observer failure");
                }
                let _ = self.0.send(snapshot);
            }
        }

        let (tx, mut resets) = mpsc::unbounded_channel();
        let dns = FailOnce(tx, true);
        let mut observers = BindingObservers::default();
        let diagnostics = Gated(mpsc::channel(1).0);
        observers.publish(1, &dns, &diagnostics);
        assert_eq!(
            timeout(Duration::from_secs(3), resets.recv()).await?,
            Some(1)
        );
        observers.publish(2, &dns, &diagnostics);
        drop((observers, dns));
        assert_eq!(
            timeout(Duration::from_secs(3), resets.recv()).await?,
            Some(2)
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_finished_worker_resubscribes_before_the_next_publication()
    -> anyhow::Result<()> {
        let (tx, mut resets) = mpsc::channel(1);
        let dns = Gated(tx);
        let diagnostics = Gated(mpsc::channel(1).0);
        let mut observers = BindingObservers::default();
        observers.publish(1, &dns, &diagnostics);
        let worker = observers.dns.as_mut().context("missing DNS worker")?;
        worker.abort();
        assert!(worker.await.is_err_and(|e| e.is_cancelled()));
        observers.publish(2, &dns, &diagnostics);
        let (value, done) = timeout(Duration::from_secs(3), resets.recv())
            .await?
            .context("no replacement worker")?;
        assert_eq!(value, 2);
        assert!(done.send(()).is_ok());
        Ok(())
    }
}
