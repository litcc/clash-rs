use super::*;
use crate::{
    Config, InternalConfig, RuntimeComponents, activate_reload,
    app::logging::LoggingError, create_components,
};
use futures::poll;

fn profile(enabled: bool) -> crate::Result<InternalConfig> {
    let mut config = Config::Str(format!(
        "tun: {{enable: {enabled}, auto-detect-interface: false}}"
    ))
    .try_parse()?;
    // A mistakenly enabled runner must fail before touching a system device.
    config.tun.device_id = "invalid://test".into();
    Ok(config)
}

async fn disabled() -> anyhow::Result<RuntimeComponents> {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir()?;
    Ok(
        create_components(cwd.path().into(), "cache.db", profile(false)?, None)
            .await?,
    )
}

async fn assert_discarded(next: &RuntimeComponents) {
    assert!(next.outbound_manager.background_tasks_stopped());
    // A stopped configuration can no longer transition to Ready.
    next.start_listeners().await;
    assert!(!next.is_ready());
}

#[tokio::test]
async fn bootstrap_failure_restores_only_a_suspended_tun() -> anyhow::Result<()> {
    let old = disabled().await?;
    let runner = &old.tun_runner;
    let _hold_restore = runner.activation.lock().await;
    for enabled in [true, false] {
        let reload = TunReload::before_bootstrap(runner, enabled).await;
        assert_eq!(
            matches!(reload, TunReload::Suspended(_)),
            cfg!(windows) && !enabled
        );
        let shutdown = CancellationToken::new();
        let mut failure = std::pin::pin!(reload.bootstrap_failed(&shutdown));
        if cfg!(windows) && !enabled {
            assert!(poll!(&mut failure).is_pending());
            shutdown.cancel();
        }
        assert!(poll!(&mut failure).is_ready());
    }

    // Exercise the early suspension path on non-Windows builders too.
    let suspended = TunReload::Pending(runner).suspend().await;
    let shutdown = CancellationToken::new();
    let mut failure =
        std::pin::pin!(TunReload::Suspended(suspended).bootstrap_failed(&shutdown));
    assert!(poll!(&mut failure).is_pending());
    shutdown.cancel();
    assert!(poll!(&mut failure).is_ready());
    old.stop_listeners().await;
    Ok(())
}

#[tokio::test]
async fn shutdown_interrupts_restore_after_failed_activation() -> anyhow::Result<()>
{
    let old = disabled().await?;
    let next = disabled().await?;
    let _hold_restore = old.tun_runner.activation.lock().await;
    let shutdown = CancellationToken::new();
    let reload = TunReload::before_bootstrap(&old.tun_runner, false).await;
    let mut activation =
        std::pin::pin!(activate_reload(reload, &next, &shutdown, || {
            Err(LoggingError::HostManaged.into())
        }));
    assert!(poll!(&mut activation).is_pending());
    assert_discarded(&next).await;
    assert!(!old.outbound_manager.background_tasks_stopped());
    shutdown.cancel();
    assert!(matches!(
        poll!(&mut activation),
        std::task::Poll::Ready(Err(Error::Logging(LoggingError::HostManaged)))
    ));
    old.stop_listeners().await;
    Ok(())
}

#[tokio::test]
async fn shutdown_discards_the_replacement_before_or_after_activation()
-> anyhow::Result<()> {
    let old = disabled().await?;
    for before_start in [true, false] {
        let next = disabled().await?;
        let shutdown = CancellationToken::new();
        if before_start {
            shutdown.cancel();
        }
        let reload = TunReload::before_bootstrap(&old.tun_runner, false).await;
        let result = activate_reload(reload, &next, &shutdown, || {
            assert!(!before_start);
            shutdown.cancel();
            Ok(())
        })
        .await;
        assert!(matches!(result, Err(Error::ShuttingDown)));
        assert_discarded(&next).await;
    }
    old.stop_listeners().await;
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::{app::net::sys::is_receiving_tun, prepare_reload};
    use anyhow::Context;
    use std::os::fd::IntoRawFd;

    fn device(name: &str) -> anyhow::Result<(InternalConfig, u32)> {
        let tun = oxi_tun::test_support::DeviceBuilder::new()
            .name(name)
            .build_sync()?;
        let index = tun.if_index()?;
        let mut config = profile(true)?;
        config.tun.device_id = format!("fd://{}", tun.into_raw_fd());
        Ok((config, index))
    }

    fn present(name: &str) -> std::io::Result<bool> {
        Ok(std::fs::read_to_string("/proc/self/net/dev")?
            .lines()
            .any(|line| {
                line.split_once(':')
                    .is_some_and(|(dev, _)| dev.trim() == name)
            }))
    }

    #[tokio::test]
    #[ignore = "requires a disposable Linux network namespace with /dev/net/tun"]
    async fn external_fd_survives_runner_restart() -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let (config, index) = device("reloadfd0")?;
        let mut same = profile(true)?;
        same.tun.device_id.clone_from(&config.tun.device_id);
        let old =
            create_components(cwd.path().into(), "cache.db", config, None).await?;
        old.tun_runner.start().await?;
        assert!(is_receiving_tun(index));
        old.tun_runner.stop().await;
        assert!(!is_receiving_tun(index));
        assert!(present("reloadfd0")?);
        old.tun_runner.start().await?;

        let shutdown = CancellationToken::new();
        let mut invalid = profile(true)?;
        invalid.general.interface = Some("missing-tun-uplink".into());
        let reload = |cfg| {
            prepare_reload(&old, cwd.path().into(), "cache.db", cfg, &shutdown)
        };
        assert!(matches!(
            reload(invalid).await,
            Err(Error::InvalidConfig(_))
        ));
        assert!(is_receiving_tun(index));
        assert!(matches!(
            reload(profile(true)?).await,
            Err(Error::Tun(oxi_tun::Error::InvalidDeviceId { .. }))
        ));
        assert!(
            is_receiving_tun(index),
            "failed start did not restore the old fd"
        );

        let next = reload(same).await?;
        let retained = old
            .tun_runner
            .inner
            .external_device()
            .context("missing retained fd")?;
        assert!(next.tun_runner.inner.external_device() == Some(retained));
        old.stop_listeners().await;
        drop(old);
        assert!(present("reloadfd0")?);
        assert!(is_receiving_tun(index));

        let (different, other) = device("reloadfd1")?;
        let last = prepare_reload(
            &next,
            cwd.path().into(),
            "cache.db",
            different,
            &shutdown,
        )
        .await?;
        assert!(
            last.tun_runner.inner.external_device()
                != next.tun_runner.inner.external_device()
        );
        assert!(!is_receiving_tun(index));
        assert!(is_receiving_tun(other));
        next.stop_listeners().await;
        drop(next);
        assert!(!present("reloadfd0")?);
        last.tun_runner.stop().await;
        last.stop_listeners().await;
        drop(last);
        assert!(!is_receiving_tun(other));
        assert!(!present("reloadfd1")?);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a disposable Linux network namespace with /dev/net/tun"]
    async fn failed_activation_releases_the_new_device_before_restore()
    -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir()?;
        let (config, index) = device("oldtun")?;
        let old =
            create_components(cwd.path().into(), "cache.db", config, None).await?;
        old.tun_runner.start().await?;
        for interrupt in [false, true] {
            let reload = TunReload::before_bootstrap(&old.tun_runner, true).await;
            let (config, other) = device("newtun")?;
            let next =
                create_components(cwd.path().into(), "cache.db", config, Some(&old))
                    .await?;
            assert!(is_receiving_tun(index));
            assert!(!next.outbound_manager.background_tasks_stopped());
            let shutdown = CancellationToken::new();
            let (started, ready) = tokio::sync::oneshot::channel();
            let mut activation =
                std::pin::pin!(activate_reload(reload, &next, &shutdown, || {
                    assert!(!is_receiving_tun(index));
                    assert!(is_receiving_tun(other));
                    let _ = started.send(());
                    Err(LoggingError::HostManaged.into())
                }));
            // The single-threaded executor cannot poll the new TUN's owner
            // until stop has yielded waiting for it.
            tokio::select! {
                biased;
                result = &mut activation => anyhow::bail!("skipped cleanup: {result:?}"),
                signal = ready => signal?,
            }
            assert!(next.outbound_manager.background_tasks_stopped());
            assert!(is_receiving_tun(other));
            if interrupt {
                shutdown.cancel();
            }
            assert!(matches!(
                activation.await,
                Err(Error::Logging(LoggingError::HostManaged))
            ));
            assert!(!is_receiving_tun(other));
            assert_eq!(is_receiving_tun(index), !interrupt);
            assert_discarded(&next).await;
        }
        old.tun_runner.stop().await;
        old.stop_listeners().await;
        Ok(())
    }
}
