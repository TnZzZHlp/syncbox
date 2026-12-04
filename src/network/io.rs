use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, Result};
use serde::Serialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf},
    time::{Instant, MissedTickBehavior, Sleep, interval_at, timeout},
};

use crate::frame;

use super::pq::{PqRecvStream, PqSendStream};

pub(super) const PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

pub(super) async fn write_json<W: AsyncWrite + Unpin, T: Serialize + Sync>(
    send: &mut W,
    value: &T,
    limit: usize,
) -> Result<()> {
    frame::write_json(send, value, limit).await?;
    send.flush()
        .await
        .context("unable to flush sync protocol frame")
}

pub(super) async fn send_while<T, W: AsyncWrite + Unpin>(
    send: &mut W,
    interval: Duration,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    keep_progress(send, interval, work, true).await
}

pub(super) async fn send_while_cancellable<T, W: AsyncWrite + Unpin>(
    send: &mut W,
    interval: Duration,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    keep_progress(send, interval, work, false).await
}

async fn keep_progress<T, W: AsyncWrite + Unpin>(
    send: &mut W,
    interval: Duration,
    work: impl Future<Output = Result<T>>,
    finish_on_error: bool,
) -> Result<T> {
    let mut timer = interval_at(Instant::now() + interval, interval);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            result = &mut work => return result,
            _ = timer.tick() => {
                let progress = async {
                    send.write_all(&0_u32.to_be_bytes()).await?;
                    send.flush().await
                };
                if let Err(error) = progress.await {
                    if finish_on_error {
                        let _ = work.await;
                    }
                    return Err(error).context("unable to send sync progress");
                }
            }
        }
    }
}

pub(super) const IO_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) type PlainRecvStream = ProgressIo<iroh::endpoint::RecvStream>;
pub(super) type SendStream = PqSendStream<ProgressIo<iroh::endpoint::SendStream>>;
pub(super) type RecvStream = PqRecvStream<PlainRecvStream>;

impl SendStream {
    pub(super) async fn finish(&mut self) -> io::Result<()> {
        self.shutdown().await
    }

    pub(super) fn reset(&mut self) {
        let _ = self.inner_mut().inner_mut().reset(0_u8.into());
    }
}

impl RecvStream {
    pub(super) fn stop(&mut self) {
        let _ = self.inner_mut().inner_mut().stop(0_u8.into());
    }

    async fn expect_final(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.read(&mut [0]).await? == 0,
            "unexpected data before final sync record"
        );
        Ok(())
    }
}

pub(super) async fn finish_client_stream(
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    send.finish()
        .await
        .context("unable to finish sending sync stream")?;
    recv.expect_final()
        .await
        .context("unable to finish receiving sync stream")
}

pub(super) async fn finish_server_stream(
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    recv.expect_final()
        .await
        .context("unable to finish receiving sync stream")?;
    send.finish()
        .await
        .context("unable to finish sending sync stream")?;
    let _ = timeout(
        Duration::from_secs(5),
        send.inner_mut().inner_mut().stopped(),
    )
    .await;
    Ok(())
}

pub(super) struct ProgressIo<T> {
    inner: T,
    timeout: Duration,
    deadline: Option<Pin<Box<Sleep>>>,
    blocked: bool,
}

impl<T> ProgressIo<T> {
    pub(super) const fn new(inner: T, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            deadline: None,
            blocked: false,
        }
    }

    pub(super) const fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    fn stalled<R>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<R>> {
        let deadline = self
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(self.timeout)));
        if !self.blocked {
            deadline.as_mut().reset(Instant::now() + self.timeout);
            self.blocked = true;
        }
        if deadline.as_mut().poll(cx).is_ready() {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "sync stream made no I/O progress",
            )))
        } else {
            Poll::Pending
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ProgressIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buffer) {
            Poll::Ready(result) => {
                this.blocked = false;
                Poll::Ready(result)
            }
            Poll::Pending => this.stalled(cx),
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ProgressIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, bytes) {
            Poll::Ready(result) => {
                this.blocked = false;
                Poll::Ready(result)
            }
            Poll::Pending => this.stalled(cx),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(result) => {
                this.blocked = false;
                Poll::Ready(result)
            }
            Poll::Pending => this.stalled(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Ready(result) => {
                this.blocked = false;
                Poll::Ready(result)
            }
            Poll::Pending => this.stalled(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_reads_time_out() {
        let (_sender, receiver) = tokio::io::duplex(1);
        let mut receiver = ProgressIo::new(receiver, Duration::from_millis(20));
        let error = receiver.read_exact(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn stalled_writes_time_out() {
        let (sender, _receiver) = tokio::io::duplex(1);
        let mut sender = ProgressIo::new(sender, Duration::from_millis(20));
        let error = sender.write_all(b"ab").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn progress_allows_transfers_longer_than_the_idle_deadline() {
        let (mut sender, receiver) = tokio::io::duplex(1);
        let mut receiver = ProgressIo::new(receiver, Duration::from_millis(80));
        let send = async {
            for byte in b"hello" {
                tokio::time::sleep(Duration::from_millis(30)).await;
                sender.write_all(&[*byte]).await.unwrap();
            }
        };
        let receive = async {
            let mut bytes = [0; 5];
            receiver.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"hello");
        };
        tokio::join!(send, receive);
    }
}
