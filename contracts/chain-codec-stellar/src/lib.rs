pub mod contract;
// no query encodes with it until this chain codec answers PayloadDigest and
// EncodeExecData
#[allow(dead_code)]
mod stellar;

pub use chain_codec_api::msg;
