//! Rust bindings of `proto/sfd/worker/v1/worker.proto`.

#![allow(clippy::derive_partial_eq_without_eq)]

/// Protocol version this build speaks.
pub const PROTOCOL_MAJOR: u32 = 1;
/// Minor version: additive changes only.
pub const PROTOCOL_MINOR: u32 = 0;

/// Fully qualified gRPC service name.
pub const SERVICE: &str = "sfd.worker.v1.DetectorWorker";

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HandshakeRequest {
    #[prost(uint32, tag = "1")]
    pub protocol_major: u32,
    #[prost(uint32, tag = "2")]
    pub protocol_minor: u32,
    #[prost(string, tag = "3")]
    pub host_version: ::prost::alloc::string::String,
    #[prost(string, tag = "4")]
    pub expected_detector_id: ::prost::alloc::string::String,
    #[prost(string, tag = "5")]
    pub config_json: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HandshakeResponse {
    #[prost(uint32, tag = "1")]
    pub protocol_major: u32,
    #[prost(uint32, tag = "2")]
    pub protocol_minor: u32,
    #[prost(string, tag = "3")]
    pub plugin_id: ::prost::alloc::string::String,
    #[prost(string, tag = "4")]
    pub plugin_version: ::prost::alloc::string::String,
    #[prost(message, optional, tag = "5")]
    pub descriptor: ::core::option::Option<DetectorDescriptor>,
    #[prost(string, tag = "6")]
    pub sdk: ::prost::alloc::string::String,
    #[prost(int32, repeated, tag = "7")]
    pub inherited_fds: ::prost::alloc::vec::Vec<i32>,
    #[prost(string, tag = "8")]
    pub refusal: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DetectorDescriptor {
    #[prost(string, tag = "1")]
    pub id: ::prost::alloc::string::String,
    #[prost(string, tag = "2")]
    pub version: ::prost::alloc::string::String,
    #[prost(string, repeated, tag = "3")]
    pub required_kinds: ::prost::alloc::vec::Vec<::prost::alloc::string::String>,
    #[prost(string, repeated, tag = "4")]
    pub optional_kinds: ::prost::alloc::vec::Vec<::prost::alloc::string::String>,
    #[prost(string, repeated, tag = "5")]
    pub signals: ::prost::alloc::vec::Vec<::prost::alloc::string::String>,
    #[prost(message, optional, tag = "6")]
    pub state: ::core::option::Option<StateNeeds>,
    #[prost(bool, tag = "7")]
    pub needs_payload: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StateNeeds {
    #[prost(string, repeated, tag = "1")]
    pub prefixes: ::prost::alloc::vec::Vec<::prost::alloc::string::String>,
    #[prost(uint32, tag = "2")]
    pub max_keys: u32,
    #[prost(uint64, tag = "3")]
    pub max_bytes: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct EntityRef {
    #[prost(string, tag = "1")]
    pub r#type: ::prost::alloc::string::String,
    #[prost(string, tag = "2")]
    pub id: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PayloadRef {
    #[prost(string, tag = "1")]
    pub source: ::prost::alloc::string::String,
    #[prost(string, tag = "2")]
    pub id: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Event {
    #[prost(string, tag = "1")]
    pub event_id: ::prost::alloc::string::String,
    #[prost(string, tag = "2")]
    pub source_id: ::prost::alloc::string::String,
    #[prost(string, tag = "3")]
    pub kind: ::prost::alloc::string::String,
    #[prost(int64, tag = "4")]
    pub event_time_unix_nanos: i64,
    #[prost(int64, tag = "5")]
    pub ingest_time_unix_nanos: i64,
    #[prost(message, repeated, tag = "6")]
    pub entities: ::prost::alloc::vec::Vec<EntityRef>,
    #[prost(string, tag = "7")]
    pub attributes_json: ::prost::alloc::string::String,
    #[prost(string, optional, tag = "8")]
    pub payload_json: ::core::option::Option<::prost::alloc::string::String>,
    #[prost(message, optional, tag = "9")]
    pub payload_ref: ::core::option::Option<PayloadRef>,
    #[prost(string, tag = "10")]
    pub classification: ::prost::alloc::string::String,
    #[prost(string, optional, tag = "11")]
    pub corrects: ::core::option::Option<::prost::alloc::string::String>,
    #[prost(enumeration = "Timeliness", tag = "12")]
    pub timeliness: i32,
    #[prost(int64, optional, tag = "13")]
    pub watermark_unix_nanos: ::core::option::Option<i64>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DataGap {
    #[prost(string, tag = "1")]
    pub source_id: ::prost::alloc::string::String,
    #[prost(int64, tag = "2")]
    pub last_ingest_time_unix_nanos: i64,
    #[prost(int64, tag = "3")]
    pub last_event_time_unix_nanos: i64,
    #[prost(int64, tag = "4")]
    pub idle_deadline_unix_nanos: i64,
    #[prost(int64, tag = "5")]
    pub watermark_before_unix_nanos: i64,
    #[prost(int64, tag = "6")]
    pub watermark_after_unix_nanos: i64,
    #[prost(int64, optional, tag = "7")]
    pub resumed_at_unix_nanos: ::core::option::Option<i64>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StateEntry {
    #[prost(string, tag = "1")]
    pub key: ::prost::alloc::string::String,
    #[prost(bytes = "vec", tag = "2")]
    pub value: ::prost::alloc::vec::Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DetectRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: ::prost::alloc::string::String,
    #[prost(int64, tag = "2")]
    pub clock_now_unix_nanos: i64,
    #[prost(message, repeated, tag = "3")]
    pub events: ::prost::alloc::vec::Vec<Event>,
    #[prost(message, repeated, tag = "4")]
    pub gaps: ::prost::alloc::vec::Vec<DataGap>,
    #[prost(message, repeated, tag = "5")]
    pub state: ::prost::alloc::vec::Vec<StateEntry>,
    #[prost(uint64, tag = "6")]
    pub request_id: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StateWrite {
    #[prost(string, tag = "1")]
    pub key: ::prost::alloc::string::String,
    #[prost(bytes = "vec", tag = "2")]
    pub value: ::prost::alloc::vec::Vec<u8>,
    #[prost(bool, tag = "3")]
    pub delete: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct EvidenceDraft {
    #[prost(string, tag = "1")]
    pub source_id: ::prost::alloc::string::String,
    #[prost(string, optional, tag = "2")]
    pub event_id: ::core::option::Option<::prost::alloc::string::String>,
    #[prost(int64, optional, tag = "3")]
    pub time_range_start_unix_nanos: ::core::option::Option<i64>,
    #[prost(int64, optional, tag = "4")]
    pub time_range_end_unix_nanos: ::core::option::Option<i64>,
    #[prost(string, optional, tag = "5")]
    pub excerpt_json: ::core::option::Option<::prost::alloc::string::String>,
    #[prost(string, tag = "6")]
    pub classification: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ObservationDraft {
    #[prost(int64, tag = "1")]
    pub window_start_unix_nanos: i64,
    #[prost(int64, tag = "2")]
    pub window_end_unix_nanos: i64,
    #[prost(message, repeated, tag = "3")]
    pub entities: ::prost::alloc::vec::Vec<EntityRef>,
    #[prost(string, tag = "4")]
    pub signal_type: ::prost::alloc::string::String,
    #[prost(double, tag = "5")]
    pub score: f64,
    #[prost(bool, tag = "6")]
    pub score_calibrated: bool,
    #[prost(string, tag = "7")]
    pub dedupe_key: ::prost::alloc::string::String,
    #[prost(string, optional, tag = "8")]
    pub expected_value_json: ::core::option::Option<::prost::alloc::string::String>,
    #[prost(string, optional, tag = "9")]
    pub observed_value_json: ::core::option::Option<::prost::alloc::string::String>,
    #[prost(string, optional, tag = "10")]
    pub threshold_json: ::core::option::Option<::prost::alloc::string::String>,
    #[prost(string, tag = "11")]
    pub severity: ::prost::alloc::string::String,
    #[prost(string, tag = "12")]
    pub classification: ::prost::alloc::string::String,
    #[prost(message, repeated, tag = "13")]
    pub evidence: ::prost::alloc::vec::Vec<EvidenceDraft>,
    #[prost(string, tag = "14")]
    pub attributes_json: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DetectResponse {
    #[prost(message, repeated, tag = "1")]
    pub drafts: ::prost::alloc::vec::Vec<ObservationDraft>,
    #[prost(message, repeated, tag = "2")]
    pub writes: ::prost::alloc::vec::Vec<StateWrite>,
    #[prost(string, tag = "3")]
    pub diagnostics_json: ::prost::alloc::string::String,
}

#[derive(Clone, Copy, PartialEq, ::prost::Message)]
pub struct HealthRequest {}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HealthResponse {
    #[prost(bool, tag = "1")]
    pub serving: bool,
    #[prost(string, tag = "2")]
    pub detail: ::prost::alloc::string::String,
    #[prost(uint64, tag = "3")]
    pub requests_served: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum Timeliness {
    Unspecified = 0,
    OnTime = 1,
    Late = 2,
}

impl Timeliness {
    /// The value's name as it appears in the `.proto`.
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::Unspecified => "TIMELINESS_UNSPECIFIED",
            Self::OnTime => "TIMELINESS_ON_TIME",
            Self::Late => "TIMELINESS_LATE",
        }
    }

    pub fn from_str_name(value: &str) -> ::core::option::Option<Self> {
        match value {
            "TIMELINESS_UNSPECIFIED" => Some(Self::Unspecified),
            "TIMELINESS_ON_TIME" => Some(Self::OnTime),
            "TIMELINESS_LATE" => Some(Self::Late),
            _ => None,
        }
    }
}

/// Encodes a `DetectRequest` with prost and hands the response body back undecoded.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawResponseCodec;

#[derive(Debug, Clone, Copy, Default)]
pub struct RawResponseEncoder;

#[derive(Debug, Clone, Copy, Default)]
pub struct RawResponseDecoder;

impl tonic::codec::Codec for RawResponseCodec {
    type Encode = DetectRequest;
    type Decode = bytes::Bytes;
    type Encoder = RawResponseEncoder;
    type Decoder = RawResponseDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        RawResponseEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        RawResponseDecoder
    }
}

impl tonic::codec::Encoder for RawResponseEncoder {
    type Item = DetectRequest;
    type Error = tonic::Status;

    fn encode(
        &mut self,
        item: DetectRequest,
        dst: &mut tonic::codec::EncodeBuf<'_>,
    ) -> Result<(), tonic::Status> {
        ::prost::Message::encode(&item, dst).map_err(|e| tonic::Status::internal(e.to_string()))
    }
}

impl tonic::codec::Decoder for RawResponseDecoder {
    type Item = bytes::Bytes;
    type Error = tonic::Status;

    fn decode(
        &mut self,
        src: &mut tonic::codec::DecodeBuf<'_>,
    ) -> Result<Option<bytes::Bytes>, tonic::Status> {
        use bytes::Buf;
        Ok(Some(src.copy_to_bytes(src.remaining())))
    }
}

/// Client for `sfd.worker.v1.DetectorWorker` (the shape `tonic-prost-build` generates).
pub mod detector_worker_client {
    #![allow(unused_variables, dead_code, missing_docs, clippy::let_unit_value)]
    use tonic::codegen::http::Uri;
    use tonic::codegen::{Body, Bytes, GrpcMethod, StdError, http};

    #[derive(Debug, Clone)]
    pub struct DetectorWorkerClient<T> {
        inner: tonic::client::Grpc<T>,
    }

    impl<T> DetectorWorkerClient<T>
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<StdError>,
        T::ResponseBody: Body<Data = Bytes> + std::marker::Send + 'static,
        <T::ResponseBody as Body>::Error: Into<StdError> + std::marker::Send,
    {
        pub fn new(inner: T) -> Self {
            let inner = tonic::client::Grpc::new(inner);
            Self { inner }
        }

        pub fn with_origin(inner: T, origin: Uri) -> Self {
            let inner = tonic::client::Grpc::with_origin(inner, origin);
            Self { inner }
        }

        /// Limits the maximum size of a decoded message.
        #[must_use]
        pub fn max_decoding_message_size(mut self, limit: usize) -> Self {
            self.inner = self.inner.max_decoding_message_size(limit);
            self
        }

        /// Limits the maximum size of an encoded message.
        #[must_use]
        pub fn max_encoding_message_size(mut self, limit: usize) -> Self {
            self.inner = self.inner.max_encoding_message_size(limit);
            self
        }

        async fn ready(&mut self) -> Result<(), tonic::Status> {
            self.inner
                .ready()
                .await
                .map_err(|e| tonic::Status::unknown(format!("Service was not ready: {}", e.into())))
        }

        pub async fn handshake(
            &mut self,
            request: impl tonic::IntoRequest<super::HandshakeRequest>,
        ) -> std::result::Result<tonic::Response<super::HandshakeResponse>, tonic::Status> {
            self.ready().await?;
            let codec = tonic_prost::ProstCodec::default();
            let path =
                http::uri::PathAndQuery::from_static("/sfd.worker.v1.DetectorWorker/Handshake");
            let mut req = request.into_request();
            req.extensions_mut()
                .insert(GrpcMethod::new(super::SERVICE, "Handshake"));
            self.inner.unary(req, path, codec).await
        }

        pub async fn detect(
            &mut self,
            request: impl tonic::IntoRequest<super::DetectRequest>,
        ) -> std::result::Result<tonic::Response<super::DetectResponse>, tonic::Status> {
            self.ready().await?;
            let codec = tonic_prost::ProstCodec::default();
            let path = http::uri::PathAndQuery::from_static("/sfd.worker.v1.DetectorWorker/Detect");
            let mut req = request.into_request();
            req.extensions_mut()
                .insert(GrpcMethod::new(super::SERVICE, "Detect"));
            self.inner.unary(req, path, codec).await
        }

        pub async fn detect_raw(
            &mut self,
            request: impl tonic::IntoRequest<super::DetectRequest>,
        ) -> std::result::Result<tonic::Response<Bytes>, tonic::Status> {
            self.ready().await?;
            let path = http::uri::PathAndQuery::from_static("/sfd.worker.v1.DetectorWorker/Detect");
            let mut req = request.into_request();
            req.extensions_mut()
                .insert(GrpcMethod::new(super::SERVICE, "Detect"));
            self.inner.unary(req, path, super::RawResponseCodec).await
        }

        pub async fn health(
            &mut self,
            request: impl tonic::IntoRequest<super::HealthRequest>,
        ) -> std::result::Result<tonic::Response<super::HealthResponse>, tonic::Status> {
            self.ready().await?;
            let codec = tonic_prost::ProstCodec::default();
            let path = http::uri::PathAndQuery::from_static("/sfd.worker.v1.DetectorWorker/Health");
            let mut req = request.into_request();
            req.extensions_mut()
                .insert(GrpcMethod::new(super::SERVICE, "Health"));
            self.inner.unary(req, path, codec).await
        }
    }
}
