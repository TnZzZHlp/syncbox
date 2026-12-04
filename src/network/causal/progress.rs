use std::future::Future;

use anyhow::Result;
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{frame, network::io::write_json};

pub(super) use crate::network::io::{PROGRESS_INTERVAL as INTERVAL, send_while};

use super::Role;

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
    write_json(send, &message, limit).await?;
    let remote = match remote {
        Some(message) => message,
        None => frame::read_json_with_progress(recv, limit).await?,
    };
    Ok((local, remote))
}

#[cfg(test)]
#[tokio::test]
async fn progress_frames_keep_a_control_read_alive_until_its_reply() {
    use std::time::Duration;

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
