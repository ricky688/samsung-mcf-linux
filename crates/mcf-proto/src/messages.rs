//! All 7 verified `ProtoMessage.MCFCoreConnectivity` proto3 messages.

/// `ProtoMessage.MCFCoreConnectivity.AuthCommand`
#[derive(Clone, PartialEq, prost::Message)]
pub struct AuthCommand {
    #[prost(int32, tag = "1")]
    pub command: i32,
    #[prost(int32, tag = "2")]
    pub result: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub address: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub nonce: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub hash: Vec<u8>,
    #[prost(string, repeated, tag = "6")]
    pub channel: Vec<String>,
    #[prost(bool, tag = "7")]
    pub support_tcp_keep: bool,
    #[prost(int32, optional, tag = "8")]
    pub scpm_revision_number: Option<i32>,
    #[prost(int32, optional, tag = "9")]
    pub member_id: Option<i32>,
}

/// `ProtoMessage.MCFCoreConnectivity.CommandPacket`
#[derive(Clone, PartialEq, prost::Message)]
pub struct CommandPacket {
    #[prost(int32, tag = "1")]
    pub handler_id: i32,
    #[prost(int32, tag = "2")]
    pub seq_number: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub adv_payload: Vec<u8>,
    #[prost(int32, tag = "5")]
    pub scpm_revision_number: i32,
    #[prost(int32, optional, tag = "6")]
    pub auth_type: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "7")]
    pub iv: Option<Vec<u8>>,
}

/// `ProtoMessage.MCFCoreConnectivity.ProtoData`
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoData {
    #[prost(message, repeated, tag = "1")]
    pub command: Vec<CommandPacket>,
    #[prost(message, repeated, tag = "2")]
    pub chunk: Vec<Chunk>,
}

/// `ProtoMessage.MCFCoreConnectivity.Chunk`
#[derive(Clone, PartialEq, prost::Message)]
pub struct Chunk {
    #[prost(bytes = "vec", tag = "1")]
    pub content: Vec<u8>,
}

/// `ProtoMessage.MCFCoreConnectivity.Command`
#[derive(Clone, PartialEq, prost::Message)]
pub struct Command {
    #[prost(int32, tag = "1")]
    pub command_id: i32,
    #[prost(int32, tag = "2")]
    pub cmd_type: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
}

/// `ProtoMessage.MCFCoreConnectivity.InstantMessage`
#[derive(Clone, PartialEq, prost::Message)]
pub struct InstantMessage {
    #[prost(bytes = "vec", tag = "1")]
    pub payload: Vec<u8>,
    #[prost(string, tag = "2")]
    pub sender_package: String,
    #[prost(string, tag = "3")]
    pub receiver_id: String,
}

/// `ProtoMessage.MCFCoreConnectivity.MCFPipeCommand`
#[derive(Clone, PartialEq, prost::Message)]
pub struct McfPipeCommand {
    #[prost(int32, tag = "1")]
    pub command_id: i32,
    #[prost(int32, tag = "2")]
    pub app_id: i32,
    #[prost(int32, tag = "3")]
    pub cmd_type: i32,
    #[prost(bytes = "vec", tag = "4")]
    pub payload: Vec<u8>,
}
