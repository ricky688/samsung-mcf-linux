//! Verified Samsung MCF Core enums (`WindowsMCFCore.exe` & `Commons.dll`).

/// `WindowsMCFCore.MCFCore.Connectivity.Common.HandlerId`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum HandlerId {
    Authentication = 0,
    AutoSwitching = 1,
    CopyPaste = 2,
    HandOff = 3,
    KeyboardShare = 4,
    Context = 5,
    Client = 6,
    Nearby = 7,
    Vst = 8,
    ResourceShare = 9,
    RemoteMedia = 10,
    MyDevice = 11,
    CpuSharing = 12,
    LogSharing = 13,
    Communication = 100,
    Test = 127,
}

impl TryFrom<i32> for HandlerId {
    type Error = i32;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Authentication),
            1 => Ok(Self::AutoSwitching),
            2 => Ok(Self::CopyPaste),
            3 => Ok(Self::HandOff),
            4 => Ok(Self::KeyboardShare),
            5 => Ok(Self::Context),
            6 => Ok(Self::Client),
            7 => Ok(Self::Nearby),
            8 => Ok(Self::Vst),
            9 => Ok(Self::ResourceShare),
            10 => Ok(Self::RemoteMedia),
            11 => Ok(Self::MyDevice),
            12 => Ok(Self::CpuSharing),
            13 => Ok(Self::LogSharing),
            100 => Ok(Self::Communication),
            127 => Ok(Self::Test),
            other => Err(other),
        }
    }
}

/// `Command.type` values (`1=Request`, `2=Response`, `3=Notify`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum CommandType {
    Request = 1,
    Response = 2,
    Notify = 3,
}

impl TryFrom<i32> for CommandType {
    type Error = i32;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Request),
            2 => Ok(Self::Response),
            3 => Ok(Self::Notify),
            other => Err(other),
        }
    }
}

/// `AuthType` bitmask/enum (`ACCOUNT=1`, `SAK=2`, `PIN=4`, `BLE_PAIRED=8`, `APP_SELF=16`, `FAMILY=32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum AuthType {
    Account = 1,
    Sak = 2,
    Pin = 4,
    BlePaired = 8,
    AppSelf = 16,
    Family = 32,
}

impl TryFrom<i32> for AuthType {
    type Error = i32;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Account),
            2 => Ok(Self::Sak),
            4 => Ok(Self::Pin),
            8 => Ok(Self::BlePaired),
            16 => Ok(Self::AppSelf),
            32 => Ok(Self::Family),
            other => Err(other),
        }
    }
}

/// 3-way `AuthCommand.command` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum AuthCommandKind {
    AuthInitiate = 1,
    AuthInitiateReply = 2,
    AuthReply = 3,
}

impl TryFrom<i32> for AuthCommandKind {
    type Error = i32;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::AuthInitiate),
            2 => Ok(Self::AuthInitiateReply),
            3 => Ok(Self::AuthReply),
            other => Err(other),
        }
    }
}

/// MCF connection authentication state (`AUTH_STATUS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum AuthStatus {
    Unauthenticated = 0,
    InProgress = 1,
    Authenticated = 2,
}

/// `MCFCommons.Enums.Channel` (`BT=0`, `TCP=1`, `TCP_DATA=2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Channel {
    Bt = 0,
    Tcp = 1,
    TcpData = 2,
}
