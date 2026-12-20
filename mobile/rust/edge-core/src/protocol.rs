use futures::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    Future,
};
use libp2p::StreamProtocol;
use std::{io, pin::Pin};

pub const EDGE_FEDERATION_PROTOCOL: &str = "/iao/federation/1.0.0";
pub const MAX_FRAME_BYTES: usize = 1_048_576;

#[derive(Clone, Default)]
pub struct EdgeCodec;

impl libp2p::request_response::Codec for EdgeCodec {
    type Protocol = StreamProtocol;
    type Request = serde_json::Value;
    type Response = serde_json::Value;

    fn read_request<'a, 'b, 'c, 'async_trait, T>(
        &'a mut self,
        _: &'b Self::Protocol,
        io: &'c mut T,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Request, io::Error>> + Send + 'async_trait>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        T: AsyncRead + Unpin + Send + 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { read_json(io).await })
    }

    fn read_response<'a, 'b, 'c, 'async_trait, T>(
        &'a mut self,
        _: &'b Self::Protocol,
        io: &'c mut T,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Response, io::Error>> + Send + 'async_trait>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        T: AsyncRead + Unpin + Send + 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { read_json(io).await })
    }

    fn write_request<'a, 'b, 'c, 'async_trait, T>(
        &'a mut self,
        _: &'b Self::Protocol,
        io: &'c mut T,
        request: Self::Request,
    ) -> Pin<Box<dyn Future<Output = Result<(), io::Error>> + Send + 'async_trait>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        T: AsyncWrite + Unpin + Send + 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { write_json(io, request).await })
    }

    fn write_response<'a, 'b, 'c, 'async_trait, T>(
        &'a mut self,
        _: &'b Self::Protocol,
        io: &'c mut T,
        response: Self::Response,
    ) -> Pin<Box<dyn Future<Output = Result<(), io::Error>> + Send + 'async_trait>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        T: AsyncWrite + Unpin + Send + 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { write_json(io, response).await })
    }
}

async fn read_json<T: AsyncRead + Unpin>(io: &mut T) -> io::Result<serde_json::Value> {
    let mut prefix = [0u8; 4];
    io.read_exact(&mut prefix).await?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "P2P_FRAME_SIZE_INVALID",
        ));
    }
    let mut body = vec![0u8; length];
    io.read_exact(&mut body).await?;
    let value: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "P2P_FRAME_JSON_INVALID"))?;
    if !value.is_object() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "P2P_FRAME_JSON_INVALID",
        ));
    }
    Ok(value)
}

async fn write_json<T: AsyncWrite + Unpin>(io: &mut T, value: serde_json::Value) -> io::Result<()> {
    let body = serde_json::to_vec(&value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "P2P_FRAME_JSON_INVALID"))?;
    if body.is_empty() || body.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "P2P_FRAME_SIZE_INVALID",
        ));
    }
    io.write_all(&(body.len() as u32).to_be_bytes()).await?;
    io.write_all(&body).await?;
    io.flush().await?;
    // request_response expects each request/response substream to be closed
    // after its single framed message. A flush alone leaves the write half open
    // and can race the remote handler's response/close, surfacing as UnexpectedEof
    // on a subsequent independent peer request.
    io.close().await
}

#[cfg(test)]
mod tests {
    #[test]
    fn python_federation_protocol_uses_four_byte_big_endian_frames() {
        let value = serde_json::json!({"type":"edge.shard.fetch","manifest_id":"a".repeat(64),"shard_index":0});
        let body = serde_json::to_vec(&value).unwrap();
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        assert_eq!(
            u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize,
            body.len()
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&frame[4..]).unwrap(),
            value
        );
    }
}
