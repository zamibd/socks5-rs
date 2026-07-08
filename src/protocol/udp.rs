//! SOCKS5 UDP request header (RFC 1928 §7).
//!
//! ```text
//! RSV(2) | FRAG(1) | ATYP(1) | DST.ADDR | DST.PORT | DATA
//! ```

use bytes::{BufMut, BytesMut};

use super::address::Address;
use super::consts::*;
use crate::error::{Result, SocksError};

/// A parsed UDP relay datagram: header address plus a slice range for the payload.
#[derive(Debug, Clone)]
pub struct UdpPacket {
    /// Fragment number (0 == standalone datagram; we reject non-zero, see below).
    pub frag: u8,
    /// Destination (outbound) or source (inbound) address.
    pub address: Address,
    /// The user payload bytes.
    pub data: Vec<u8>,
}

impl UdpPacket {
    /// Parse a UDP relay datagram from a raw buffer received on the relay socket.
    pub fn parse(buf: &[u8]) -> Result<UdpPacket> {
        if buf.len() < UDP_HEADER_PREFIX {
            return Err(SocksError::Malformed("short udp header".into()).into());
        }
        // buf[0], buf[1] = RSV (0x0000)
        let frag = buf[2];
        let (address, addr_len) = Address::parse(&buf[3..])?;
        let data_start = 3 + addr_len;
        let data = buf[data_start..].to_vec();
        Ok(UdpPacket {
            frag,
            address,
            data,
        })
    }

    /// Encode a UDP relay datagram (RSV=0, FRAG=0) for the given address + payload.
    pub fn encode(address: &Address, data: &[u8]) -> BytesMut {
        let mut buf =
            BytesMut::with_capacity(UDP_HEADER_PREFIX + address.serialized_len() + data.len());
        buf.put_u16(0); // RSV
        buf.put_u8(0); // FRAG
        address.encode(&mut buf);
        buf.put_slice(data);
        buf
    }

    /// Whether this datagram is fragmented (we do not reassemble fragments; a
    /// non-zero FRAG value must be dropped per common SOCKS5 practice).
    pub fn is_fragment(&self) -> bool {
        self.frag != 0
    }
}
