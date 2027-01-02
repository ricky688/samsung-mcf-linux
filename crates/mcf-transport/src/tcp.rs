use bytes::BytesMut;
use mcf_proto::{
    encode_delimited, try_decode_delimited, AuthStatus, Command, CommandPacket, HandlerId,
    ProtoData,
};
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::auth::{AuthConfig, AuthSession};
use crate::TransportError;

pub const TCP_MAX_BUFFER_SIZE: usize = 0x80000; // 512 KiB (TCPConfig.MAX_BUFFER_SIZE)

pub struct McfTcpServer {
    listener: TcpListener,
}

impl McfTcpServer {
    /// Binds to `addr` (use `"0.0.0.0:0"` for ephemeral port matching `TCPServer`).
    pub async fn bind(addr: &str) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }

    pub fn local_port(&self) -> Result<u16, TransportError> {
        Ok(self.listener.local_addr()?.port())
    }

    pub async fn accept(&self) -> Result<(TcpStream, SocketAddr), TransportError> {
        Ok(self.listener.accept().await?)
    }
}

pub struct McfConnection<S = TcpStream> {
    stream: S,
    read_buf: BytesMut,
    auth: AuthSession,
}

impl McfConnection<TcpStream> {
    /// Connects to `addr` and completes the 3-way ECDH `AuthHandler` handshake as initiator.
    pub async fn connect_and_auth<F>(
        addr: SocketAddr,
        config: AuthConfig,
        allowed_peer: F,
    ) -> Result<Self, TransportError>
    where
        F: Fn(&[u8; 6]) -> bool,
    {
        let stream = TcpStream::connect(addr).await?;
        Self::connect_with_stream(stream, config, allowed_peer).await
    }

    /// Connects to a peer's TCP Data Channel (`AuthCommand.channel = [channel_name]`).
    pub async fn connect_data_channel<F>(
        addr: SocketAddr,
        config: AuthConfig,
        channel_name: String,
        allowed_peer: F,
    ) -> Result<Self, TransportError>
    where
        F: Fn(&[u8; 6]) -> bool,
    {
        let stream = TcpStream::connect(addr).await?;
        let mut conn = Self {
            stream,
            read_buf: BytesMut::with_capacity(4096),
            auth: AuthSession::with_channels(config, vec![channel_name]),
        };
        let init_pkt = conn.auth.initiate()?;
        conn.write_delimited(&init_pkt).await?;

        let reply_pkt: CommandPacket = conn.read_delimited().await?;
        let step = conn.auth.handle_packet(&reply_pkt, allowed_peer)?;
        if let Some(final_pkt) = step.reply {
            conn.write_delimited(&final_pkt).await?;
        }
        if conn.auth.status() != AuthStatus::Authenticated {
            return Err(TransportError::AuthFailed(
                "data channel handshake did not complete".into(),
            ));
        }
        Ok(conn)
    }

    /// Accepts an incoming `TcpStream` and completes the 3-way ECDH `AuthHandler` handshake as responder.
    pub async fn accept_and_auth<F>(
        stream: TcpStream,
        config: AuthConfig,
        allowed_peer: F,
    ) -> Result<Self, TransportError>
    where
        F: Fn(&[u8; 6]) -> bool,
    {
        Self::accept_with_stream(stream, config, allowed_peer).await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> McfConnection<S> {
    /// Runs the 3-way ECDH `AuthHandler` handshake as initiator over any async stream (TCP or RFCOMM).
    pub async fn connect_with_stream<F>(
        stream: S,
        config: AuthConfig,
        allowed_peer: F,
    ) -> Result<Self, TransportError>
    where
        F: Fn(&[u8; 6]) -> bool,
    {
        let mut conn = Self {
            stream,
            read_buf: BytesMut::with_capacity(4096),
            auth: AuthSession::new(config),
        };
        let init_pkt = conn.auth.initiate()?;
        conn.write_delimited(&init_pkt).await?;

        let reply_pkt: CommandPacket = conn.read_delimited().await?;
        let step = conn.auth.handle_packet(&reply_pkt, allowed_peer)?;
        if let Some(final_pkt) = step.reply {
            conn.write_delimited(&final_pkt).await?;
        }
        if conn.auth.status() != AuthStatus::Authenticated {
            return Err(TransportError::AuthFailed("handshake did not complete".into()));
        }
        Ok(conn)
    }

    /// Runs the 3-way ECDH `AuthHandler` handshake as responder over any async stream (TCP or RFCOMM).
    pub async fn accept_with_stream<F>(
        stream: S,
        config: AuthConfig,
        allowed_peer: F,
    ) -> Result<Self, TransportError>
    where
        F: Fn(&[u8; 6]) -> bool,
    {
        let mut conn = Self {
            stream,
            read_buf: BytesMut::with_capacity(4096),
            auth: AuthSession::new(config),
        };
        while conn.auth.status() != AuthStatus::Authenticated {
            let pkt: CommandPacket = conn.read_delimited().await?;
            let step = conn.auth.handle_packet(&pkt, &allowed_peer)?;
            if let Some(reply) = step.reply {
                conn.write_delimited(&reply).await?;
            }
        }
        Ok(conn)
    }

    pub fn auth(&self) -> &AuthSession {
        &self.auth
    }

    /// Gracefully shuts down the underlying TCP or RFCOMM stream so the peer sees EOF/DISC immediately.
    pub async fn shutdown(&mut self) {
        let _ = self.stream.shutdown().await;
    }

    /// Sends an AES-256-CBC encrypted post-auth `CommandPacket` with `adv_payload` (raw BLE LTV frame).
    pub async fn send_command_with_adv(
        &mut self,
        handler_id: HandlerId,
        seq_number: i32,
        cmd: &Command,
        adv_payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        let pkt = self
            .auth
            .encrypt_command_packet_with_adv(handler_id, seq_number, cmd, adv_payload)?;
        self.write_delimited(&pkt).await
    }

    /// Sends an AES-256-CBC encrypted post-auth `CommandPacket` directly (control channel framing).
    pub async fn send_command(
        &mut self,
        handler_id: HandlerId,
        seq_number: i32,
        cmd: &Command,
    ) -> Result<(), TransportError> {
        self.send_command_with_adv(handler_id, seq_number, cmd, Vec::new())
            .await
    }

    pub async fn send_proto_data(&mut self, frame: &ProtoData) -> Result<(), TransportError> {
        self.write_delimited(frame).await
    }

    pub async fn recv_proto_data(&mut self) -> Result<ProtoData, TransportError> {
        self.read_delimited().await
    }

    /// Receives the next length-delimited `CommandPacket` and decrypts it into `(CommandPacket, Command)`.
    pub async fn recv_command(&mut self) -> Result<(CommandPacket, Command), TransportError> {
        let pkt: CommandPacket = self.read_delimited().await?;
        let cmd = self.auth.decrypt_command_packet(&pkt)?;
        Ok((pkt, cmd))
    }

    async fn write_delimited<M: prost::Message>(&mut self, msg: &M) -> Result<(), TransportError> {
        let bytes = encode_delimited(msg);
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn read_delimited<M: prost::Message + Default>(&mut self) -> Result<M, TransportError> {
        loop {
            if let Some(msg) = try_decode_delimited(&mut self.read_buf)? {
                return Ok(msg);
            }
            let n = self.stream.read_buf(&mut self.read_buf).await?;
            if n == 0 {
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed connection",
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthConfig;
    use mcf_proto::Command;

    #[tokio::test]
    async fn generic_duplex_stream_handshake_and_encrypted_command() {
        let key = [0x42u8; 32];
        let mac_a = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
        let mac_b = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02];
        let cfg_a = AuthConfig {
            user_aes_key: key,
            local_bt_mac: mac_a,
            auth_type: mcf_proto::AuthType::Account,
            scpm_revision: 1,
            member_id: None,
            support_tcp_keep: false,
        };
        let cfg_b = AuthConfig {
            user_aes_key: key,
            local_bt_mac: mac_b,
            auth_type: mcf_proto::AuthType::Account,
            scpm_revision: 1,
            member_id: None,
            support_tcp_keep: false,
        };

        let (stream_a, stream_b) = tokio::io::duplex(8192);
        let (res_a, res_b) = tokio::join!(
            McfConnection::connect_with_stream(stream_a, cfg_a, |_| true),
            McfConnection::accept_with_stream(stream_b, cfg_b, |_| true),
        );
        let mut conn_a = res_a.expect("initiator duplex handshake");
        let mut conn_b = res_b.expect("responder duplex handshake");

        let cmd = Command {
            command_id: 1,
            payload: b"hello-rfcomm".to_vec(),
            ..Default::default()
        };
        conn_a
            .send_command(HandlerId::CopyPaste, 1, &cmd)
            .await
            .expect("send over duplex");
        let (pkt, decoded) = conn_b.recv_command().await.expect("recv over duplex");
        assert_eq!(pkt.handler_id, HandlerId::CopyPaste as i32);
        assert_eq!(decoded.payload, b"hello-rfcomm");
    }
}
