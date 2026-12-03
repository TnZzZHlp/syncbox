use std::{future::Future, time::Duration};

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt as _},
    time::{Instant, MissedTickBehavior, interval_at},
};

use crate::frame;

use super::Role;

pub(super) const INTERVAL: Duration = Duration::from_secs(5);

pub(super) async fn send_while<T, W: AsyncWrite + Unpin>(
    send: &mut W,
    interval: Duration,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let mut timer = interval_at(Instant::now() + interval, interval);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            result = &mut work => return result,
            _ = timer.tick() => {
                if let Err(error) = send.write_all(&0_u32.to_be_bytes()).await {
                    let _ = work.await;
                    return Err(error).context("unable to send causal progress");
                }
            }
        }
    }
}

pub(super) async fn ordered<
    Local,
    Message: Serialize + DeserializeOwned + Sync,
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
>(
    send: &mut W,
    recv: &mut R,
    limit: usize,
    role: Role,
    work: impl Future<Output = Result<(Local, Message)>>,
) -> Result<(Local, Message)> {
    let remote = if matches!(role, Role::Server) {
        Some(frame::read_json_with_progress(recv, limit).await?)
    } else {
        None
    };
    let (local, message) = send_while(send, INTERVAL, work).await?;
    frame::write_json(send, &message, limit).await?;
    let remote = match remote {
        Some(message) => message,
        None => frame::read_json_with_progress(recv, limit).await?,
    };
    Ok((local, remote))
}

#[cfg(test)]
#[tokio::test]
async fn progress_frames_keep_a_control_read_alive_until_its_reply() {
    use crate::network::io::ProgressIo;

    let (mut send, recv) = tokio::io::duplex(16);
    let mut recv = ProgressIo::new(recv, Duration::from_millis(200));
    let sender = async {
        let value = send_while(&mut send, Duration::from_millis(20), async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            Ok(true)
        })
        .await
        .unwrap();
        frame::write_json(&mut send, &value, 16).await.unwrap();
    };
    let reader = async {
        assert!(
            frame::read_json_with_progress::<_, bool>(&mut recv, 16)
                .await
                .unwrap()
        );
    };
    tokio::join!(sender, reader);
}
