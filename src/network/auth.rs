use anyhow::{Context, Result, anyhow, ensure};
use hmac::{Hmac, KeyInit as _, Mac as _};
use iroh::{EndpointId, endpoint};
use ml_kem::{
    B32, DecapsulationKey768, EncapsulationKey768,
    kem::{Decapsulate as _, Encapsulate as _, Generate as _, KeyExport as _},
};
use rand::RngExt as _;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    time::timeout,
};
use zeroize::{Zeroize as _, Zeroizing};

use crate::types::{PROTOCOL_VERSION, ShareConfig, ShareId};

use super::{
    HANDSHAKE_TIMEOUT,
    io::{IO_IDLE_TIMEOUT, PlainRecvStream, ProgressIo, RecvStream, SendStream},
    pq::{Direction, PqRecvStream, PqSendStream, RecordCipher},
};

const AUTH_MAGIC: [u8; 4] = *b"SBXA";
const HEADER_LENGTH: usize = 4 + 2;
const EK_LENGTH: usize = 1184;
const CT_LENGTH: usize = 1088;
const CLIENT_BODY_LENGTH: usize = 32 + 32 + 32 + EK_LENGTH + 32;
const SERVER_BODY_LENGTH: usize = 32 + 32 + 32 + 32 + CT_LENGTH + 32;
pub(super) const CLIENT_HELLO_LENGTH: usize = HEADER_LENGTH + CLIENT_BODY_LENGTH;

pub(super) async fn authenticate_client_stream(
    config: &ShareConfig,
    local: EndpointId,
    peer: EndpointId,
    send: endpoint::SendStream,
    recv: endpoint::RecvStream,
) -> Result<(SendStream, RecvStream)> {
    let mut send = ProgressIo::new(send, IO_IDLE_TIMEOUT);
    let mut recv = ProgressIo::new(recv, IO_IDLE_TIMEOUT);
    let client = ClientHandshake::new(config, &local, &peer);
    let server = timeout(HANDSHAKE_TIMEOUT, async {
        send.write_all(&client.hello.encode())
            .await
            .context("unable to send sync authentication")?;
        ServerHello::read(&mut recv).await
    })
    .await
    .context("timed out waiting for peer authentication")??;
    let SessionKeys { c2s, s2c } = client.complete(&server, config, &local, &peer)?;
    Ok((PqSendStream::new(send, c2s), PqRecvStream::new(recv, s2c)))
}

pub(super) async fn authenticate_server_stream(
    config: &ShareConfig,
    client: EndpointId,
    local: EndpointId,
    hello: &ClientHello,
    send: endpoint::SendStream,
    recv: PlainRecvStream,
) -> Result<(SendStream, RecvStream)> {
    let mut send = ProgressIo::new(send, IO_IDLE_TIMEOUT);
    let (server, SessionKeys { c2s, s2c }) = hello.respond(config, &client, &local)?;
    timeout(HANDSHAKE_TIMEOUT, send.write_all(&server.encode()))
        .await
        .context("timed out sending sync authentication")?
        .context("unable to send sync authentication")?;
    Ok((PqSendStream::new(send, s2c), PqRecvStream::new(recv, c2s)))
}

struct ClientHandshake {
    hello: ClientHello,
    dk: DecapsulationKey768,
}

impl ClientHandshake {
    fn new(config: &ShareConfig, client: &EndpointId, server: &EndpointId) -> Self {
        let mut rng = rand::rng();
        let dk = DecapsulationKey768::generate_from_rng(&mut rng);
        let mut hello = ClientHello {
            share_id: config.share_id,
            client_id: *client,
            nonce: rng.random(),
            ek: dk.encapsulation_key().to_bytes().into(),
            proof: [0; 32],
        };
        hello.proof = Transcript::new(config, client, server, &hello).proof(None);
        Self { hello, dk }
    }

    fn complete(
        self,
        hello: &ServerHello,
        config: &ShareConfig,
        client: &EndpointId,
        server: &EndpointId,
    ) -> Result<SessionKeys> {
        let Self {
            hello: client_hello,
            dk,
        } = self;
        ensure!(
            hello.share_id == config.share_id
                && hello.server_id == *server
                && hello.client_nonce == client_hello.nonce,
            "sync server authentication is not bound to its transport identity"
        );
        let transcript = Transcript::new(config, client, server, &client_hello);
        let expected = transcript.proof(Some((&hello.server_nonce, &hello.ct)));
        ensure!(
            bool::from(expected.ct_eq(&hello.proof)),
            "sync server authentication failed"
        );
        let shared = Zeroizing::new(dk.decapsulate((&hello.ct).into()));
        drop(dk);
        Ok(transcript.keys(&shared, &hello.server_nonce))
    }
}

pub(super) struct ClientHello {
    pub(super) share_id: ShareId,
    client_id: EndpointId,
    nonce: [u8; 32],
    ek: [u8; EK_LENGTH],
    proof: [u8; 32],
}

impl ClientHello {
    pub(super) async fn read(recv: &mut (impl AsyncRead + Unpin)) -> Result<Self> {
        let bytes = read_body::<CLIENT_BODY_LENGTH>(recv).await?;
        let (share, rest) = bytes.split_first_chunk::<32>().expect("client share ID");
        let (client, rest) = rest.split_first_chunk::<32>().expect("client endpoint ID");
        let (nonce, rest) = rest.split_first_chunk::<32>().expect("client nonce");
        let (ek, proof) = rest
            .split_first_chunk::<EK_LENGTH>()
            .expect("client ML-KEM key");
        Ok(Self {
            share_id: ShareId(*share),
            client_id: EndpointId::from_bytes(client)
                .map_err(|_| anyhow!("invalid sync client endpoint ID"))?,
            nonce: *nonce,
            ek: *ek,
            proof: proof.try_into()?,
        })
    }

    fn encode(&self) -> [u8; CLIENT_HELLO_LENGTH] {
        let mut bytes = [0; CLIENT_HELLO_LENGTH];
        encode_hello(
            &mut bytes,
            &[
                self.share_id.as_bytes(),
                self.client_id.as_bytes(),
                &self.nonce,
                &self.ek,
                &self.proof,
            ],
        );
        bytes
    }

    fn respond(
        &self,
        config: &ShareConfig,
        client: &EndpointId,
        server: &EndpointId,
    ) -> Result<(ServerHello, SessionKeys)> {
        ensure!(
            self.share_id == config.share_id && self.client_id == *client,
            "sync client authentication is not bound to its transport identity"
        );
        let transcript = Transcript::new(config, client, server, self);
        ensure!(
            bool::from(transcript.proof(None).ct_eq(&self.proof)),
            "sync client authentication failed"
        );
        let ek = EncapsulationKey768::new((&self.ek).into())
            .map_err(|_| anyhow!("invalid sync ML-KEM encapsulation key"))?;
        let mut rng = rand::rng();
        let (ct, mut shared) = ek.encapsulate_with_rng(&mut rng);
        let secret = Zeroizing::new(shared);
        shared.zeroize();
        let server_nonce = rng.random();
        let ct = ct.into();
        let proof = transcript.proof(Some((&server_nonce, &ct)));
        Ok((
            ServerHello {
                share_id: config.share_id,
                server_id: *server,
                client_nonce: self.nonce,
                server_nonce,
                ct,
                proof,
            },
            transcript.keys(&secret, &server_nonce),
        ))
    }
}

struct ServerHello {
    share_id: ShareId,
    server_id: EndpointId,
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
    ct: [u8; CT_LENGTH],
    proof: [u8; 32],
}

impl ServerHello {
    async fn read(recv: &mut (impl AsyncRead + Unpin)) -> Result<Self> {
        let bytes = read_body::<SERVER_BODY_LENGTH>(recv).await?;
        let (share, rest) = bytes.split_first_chunk::<32>().expect("server share ID");
        let (server, rest) = rest.split_first_chunk::<32>().expect("server endpoint ID");
        let (client_nonce, rest) = rest.split_first_chunk::<32>().expect("echoed client nonce");
        let (server_nonce, rest) = rest.split_first_chunk::<32>().expect("server nonce");
        let (ct, proof) = rest
            .split_first_chunk::<CT_LENGTH>()
            .expect("server ML-KEM ciphertext");
        Ok(Self {
            share_id: ShareId(*share),
            server_id: EndpointId::from_bytes(server)
                .map_err(|_| anyhow!("invalid sync server endpoint ID"))?,
            client_nonce: *client_nonce,
            server_nonce: *server_nonce,
            ct: *ct,
            proof: proof.try_into()?,
        })
    }

    fn encode(&self) -> [u8; HEADER_LENGTH + SERVER_BODY_LENGTH] {
        let mut bytes = [0; HEADER_LENGTH + SERVER_BODY_LENGTH];
        encode_hello(
            &mut bytes,
            &[
                self.share_id.as_bytes(),
                self.server_id.as_bytes(),
                &self.client_nonce,
                &self.server_nonce,
                &self.ct,
                &self.proof,
            ],
        );
        bytes
    }
}

fn encode_hello(output: &mut [u8], fields: &[&[u8]]) {
    let mut remaining = output;
    for field in [&AUTH_MAGIC[..], &PROTOCOL_VERSION.to_be_bytes()]
        .into_iter()
        .chain(fields.iter().copied())
    {
        let (bytes, rest) = remaining.split_at_mut(field.len());
        bytes.copy_from_slice(field);
        remaining = rest;
    }
}

async fn read_body<const N: usize>(recv: &mut (impl AsyncRead + Unpin)) -> Result<[u8; N]> {
    let mut header = [0; HEADER_LENGTH];
    recv.read_exact(&mut header)
        .await
        .context("unable to read sync authentication header")?;
    ensure!(
        header[..4] == AUTH_MAGIC,
        "invalid sync authentication magic"
    );
    ensure!(
        header[4..] == PROTOCOL_VERSION.to_be_bytes(),
        "unsupported sync protocol version"
    );
    let mut bytes = [0; N];
    recv.read_exact(&mut bytes)
        .await
        .context("unable to read sync authentication body")?;
    Ok(bytes)
}

struct Transcript<'a> {
    config: &'a ShareConfig,
    client: &'a EndpointId,
    server: &'a EndpointId,
    hello: &'a ClientHello,
}

struct SessionKeys {
    c2s: RecordCipher,
    s2c: RecordCipher,
}

impl<'a> Transcript<'a> {
    const fn new(
        config: &'a ShareConfig,
        client: &'a EndpointId,
        server: &'a EndpointId,
        hello: &'a ClientHello,
    ) -> Self {
        Self {
            config,
            client,
            server,
            hello,
        }
    }

    fn proof(&self, response: Option<(&[u8; 32], &[u8; CT_LENGTH])>) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.config.share_secret.as_bytes())
            .expect("HMAC accepts a fixed-size key");
        mac.update(b"syncbox/auth/v11/pq");
        mac.update(if response.is_some() {
            b"server"
        } else {
            b"client"
        });
        for field in self.prefix() {
            mac.update(field);
        }
        if let Some((nonce, _)) = response {
            mac.update(nonce);
        }
        mac.update(&self.hello.ek);
        if let Some((_, ct)) = response {
            mac.update(ct);
        }
        mac.finalize().into_bytes().into()
    }

    fn prefix(&self) -> [&[u8; 32]; 4] {
        [
            self.config.share_id.as_bytes(),
            self.client.as_bytes(),
            self.server.as_bytes(),
            &self.hello.nonce,
        ]
    }

    fn key_material(&self, shared: &B32, server_nonce: &[u8; 32]) -> Zeroizing<[u8; 72]> {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key("syncbox pq-stream v11"));
        hasher.update(shared);
        hasher.update(self.config.share_secret.as_bytes());
        for field in self.prefix() {
            hasher.update(field);
        }
        hasher.update(server_nonce);
        let mut output = Zeroizing::new([0; 72]);
        Zeroizing::new(hasher.finalize_xof()).fill(output.as_mut());
        output
    }

    fn keys(&self, shared: &B32, server_nonce: &[u8; 32]) -> SessionKeys {
        let output = self.key_material(shared, server_nonce);
        let (c2s, s2c) = output.split_at(36);
        SessionKeys {
            c2s: RecordCipher::new(
                c2s.try_into().expect("client-to-server material"),
                Direction::ClientToServer,
            ),
            s2c: RecordCipher::new(
                s2c.try_into().expect("server-to-client material"),
                Direction::ServerToClient,
            ),
        }
    }
}

#[cfg(test)]
#[path = "tests/auth.rs"]
mod tests;
