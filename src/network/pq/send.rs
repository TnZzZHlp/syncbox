use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use chacha20poly1305::aead::inout::InOutBuf;
use tokio::io::AsyncWrite;
use zeroize::Zeroizing;

use super::{
    DATA, FINAL, HEADER_LEN, MAX_RECORD_PLAINTEXT, RecordCipher, SEQ_LIMIT, TAG_LEN, invalid,
};

const MAX_WRITE_RECORDS: usize = 4;

pub(in crate::network) struct PqSendStream<W> {
    inner: W,
    crypto: RecordCipher,
    record: Zeroizing<Vec<u8>>,
    written: usize,
    queued: usize,
    state: State,
}

#[derive(PartialEq, Eq)]
enum State {
    Writing,
    Finalizing,
    Finished,
    Failed,
}

impl<W> PqSendStream<W> {
    pub(in crate::network) fn new(inner: W, crypto: RecordCipher) -> Self {
        Self {
            inner,
            crypto,
            record: Zeroizing::new(Vec::new()),
            written: 0,
            queued: 0,
            state: State::Writing,
        }
    }

    pub(in crate::network) const fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    fn queue(&mut self, flag: u8, bytes: &[u8]) -> io::Result<()> {
        self.crypto.check_sequence(flag)?;
        let len = if bytes.len() == MAX_RECORD_PLAINTEXT {
            0
        } else {
            u16::try_from(bytes.len()).expect("bounded record plaintext length")
        };
        let [hi, lo] = len.to_be_bytes();
        let header = [flag, hi, lo];
        let start = self.queued + HEADER_LEN;
        let end = start + bytes.len();
        let next = end + TAG_LEN;
        if next > self.record.len() {
            self.record.resize(next, 0);
        }
        self.record[self.queued..start].copy_from_slice(&header);
        let body = InOutBuf::new(bytes, &mut self.record[start..end])
            .expect("record plaintext and ciphertext lengths match");
        match self.crypto.seal(header, body) {
            Ok(tag) => self.record[end..next].copy_from_slice(&tag),
            Err(error) => {
                self.state = State::Failed;
                return Err(error);
            }
        }
        self.queued = next;
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin> PqSendStream<W> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.queued {
            match ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.record[self.written..self.queued])
            ) {
                Ok(0) => {
                    self.state = State::Failed;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(count) => self.written += count,
                Err(error) => {
                    self.state = State::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.queued = 0;
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for PqSendStream<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.state != State::Writing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain(cx))?;
        this.crypto.check_sequence(DATA)?;
        let available = (SEQ_LIMIT - 1 - this.crypto.seq).min(MAX_WRITE_RECORDS as u64);
        let count = bytes
            .len()
            .min(usize::try_from(available).expect("bounded record count") * MAX_RECORD_PLAINTEXT);
        for record in bytes[..count].chunks(MAX_RECORD_PLAINTEXT) {
            this.queue(DATA, record)?;
        }
        if let Poll::Ready(result) = this.poll_drain(cx) {
            result?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.state {
            State::Failed => return Poll::Ready(Err(invalid("sync send stream failed"))),
            State::Finished => return Poll::Ready(Ok(())),
            _ => {}
        }
        ready!(this.poll_drain(cx))?;
        let result = ready!(Pin::new(&mut this.inner).poll_flush(cx));
        if result.is_err() {
            this.state = State::Failed;
        }
        Poll::Ready(result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.state {
            State::Failed => return Poll::Ready(Err(invalid("sync send stream failed"))),
            State::Finished => return Poll::Ready(Ok(())),
            State::Writing => {
                ready!(this.poll_drain(cx))?;
                this.queue(FINAL, &[])?;
                this.state = State::Finalizing;
            }
            State::Finalizing => {}
        }
        ready!(this.poll_drain(cx))?;
        let result = ready!(Pin::new(&mut this.inner).poll_shutdown(cx));
        this.state = if result.is_ok() {
            State::Finished
        } else {
            State::Failed
        };
        Poll::Ready(result)
    }
}
