use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, ReadBuf};
use zeroize::{Zeroize as _, Zeroizing};

use super::{HEADER_LEN, Header, RecordCipher, TAG_LEN, invalid, plaintext_len};

pub(in crate::network) struct PqRecvStream<R> {
    inner: R,
    crypto: RecordCipher,
    header: Header,
    body: Zeroizing<Vec<u8>>,
    state: State,
}

enum State {
    Header(usize),
    Body { read: usize, len: usize },
    Plaintext { offset: usize, len: usize },
    Final,
    Eof,
    Failed,
}

impl<R> PqRecvStream<R> {
    pub(in crate::network) fn new(inner: R, crypto: RecordCipher) -> Self {
        Self {
            inner,
            crypto,
            header: [0; HEADER_LEN],
            body: Zeroizing::new(Vec::new()),
            state: State::Header(0),
        }
    }

    pub(in crate::network) const fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }
}

impl<R: AsyncRead + Unpin> PqRecvStream<R> {
    fn poll_record(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                State::Header(read) => {
                    ready!(poll_fill(&mut self.inner, cx, &mut self.header, read))?;
                    let len = plaintext_len(self.header)?;
                    self.body.resize(len + TAG_LEN, 0);
                    self.state = State::Body { read: 0, len };
                }
                State::Body { read, len } => {
                    ready!(poll_fill(&mut self.inner, cx, &mut self.body, read))?;
                    self.crypto.open(self.header, &mut self.body)?;
                    self.state = if *len == 0 {
                        State::Final
                    } else {
                        State::Plaintext {
                            offset: 0,
                            len: *len,
                        }
                    };
                }
                State::Plaintext { offset, len } => {
                    let end = *offset + output.remaining().min(*len - *offset);
                    let bytes = &mut self.body[*offset..end];
                    output.put_slice(bytes);
                    bytes.zeroize();
                    *offset = end;
                    if end == *len {
                        self.state = State::Header(0);
                    }
                    return Poll::Ready(Ok(()));
                }
                State::Final => {
                    let mut extra = [0];
                    let mut buffer = ReadBuf::new(&mut extra);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buffer))?;
                    if !buffer.filled().is_empty() {
                        return Poll::Ready(Err(invalid("data after final sync record")));
                    }
                    self.state = State::Eof;
                }
                State::Eof => return Poll::Ready(Ok(())),
                State::Failed => return Poll::Ready(Err(invalid("sync receive stream failed"))),
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PqRecvStream<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let result = ready!(this.poll_record(cx, output));
        if result.is_err() {
            this.body.zeroize();
            this.state = State::Failed;
        }
        Poll::Ready(result)
    }
}

fn poll_fill<R: AsyncRead + Unpin>(
    reader: &mut R,
    cx: &mut Context<'_>,
    bytes: &mut [u8],
    read: &mut usize,
) -> Poll<io::Result<()>> {
    while *read < bytes.len() {
        let mut buffer = ReadBuf::new(&mut bytes[*read..]);
        ready!(Pin::new(&mut *reader).poll_read(cx, &mut buffer))?;
        if buffer.filled().is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sync stream ended without a complete authenticated final record",
            )));
        }
        *read += buffer.filled().len();
    }
    Poll::Ready(Ok(()))
}
