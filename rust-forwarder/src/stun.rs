//! Isolated Binding response generator. No TURN, peer traffic or authentication.
use anyhow::{Result, ensure};
use std::net::SocketAddrV4;
pub fn binding_response(request: &[u8], mapped: SocketAddrV4) -> Result<Vec<u8>> {
    ensure!(
        request.len() >= 20 && request[..2] == [0, 1] && request[4..8] == [0x21, 0x12, 0xa4, 0x42],
        "not a STUN Binding request"
    );
    let length = usize::from(u16::from_be_bytes([request[2], request[3]]));
    ensure!(
        length.is_multiple_of(4) && request.len() == 20 + length,
        "invalid STUN length"
    );
    let mut response = vec![0; 40];
    response[..4].copy_from_slice(&[1, 1, 0, 20]);
    response[4..20].copy_from_slice(&request[4..20]);
    response[20..26].copy_from_slice(&[0, 0x20, 0, 8, 0, 1]);
    response[26..28].copy_from_slice(&(mapped.port() ^ 0x2112).to_be_bytes());
    for (index, byte) in mapped.ip().octets().iter().enumerate() {
        response[28 + index] = *byte ^ request[4 + index];
    }
    response[32..36].copy_from_slice(&[0x80, 0x28, 0, 4]);
    let fingerprint = crc32(&response[..32]) ^ 0x5354554e;
    response[36..40].copy_from_slice(&fingerprint.to_be_bytes());
    Ok(response)
}
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffffffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binding_response_preserves_transaction_and_encodes_mapped_address() {
        let mut request = [0u8; 20];
        request[1] = 1;
        request[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        request[8..20].copy_from_slice(b"transaction!");
        let mapped: SocketAddrV4 = "203.0.113.123:45000".parse().unwrap();
        let response = binding_response(&request, mapped).unwrap();
        assert_eq!(&response[4..20], &request[4..20]);
        assert_eq!(
            u16::from_be_bytes([response[26], response[27]]) ^ 0x2112,
            45000
        );
        assert_eq!(
            &response[28..32],
            &[203 ^ 0x21, 0x12, 113 ^ 0xa4, 123 ^ 0x42]
        );
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert!(binding_response(&request[..19], mapped).is_err());
        request[3] = 4;
        assert!(binding_response(&request, mapped).is_err());
    }
}
