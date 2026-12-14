//! AnyConnect deflate uses a persistent raw stream per direction and a
//! cumulative, network-order Adler-32 after each sync-flushed packet.
use anyhow::{Result, ensure};
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

fn adler(sum: u32, data: &[u8]) -> u32 {
    let (mut a, mut b) = (sum & 65535, sum >> 16);
    for v in data {
        a = (a + u32::from(*v)) % 65521;
        b = (b + a) % 65521;
    }
    b << 16 | a
}
pub struct Encoder(Compress, u32);
impl Encoder {
    pub fn new() -> Self {
        Self(
            Compress::new_with_window_bits(Compression::fast(), false, 12),
            1,
        )
    }
    pub fn encode(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0; 65531];
        let (i, o) = (self.0.total_in(), self.0.total_out());
        self.0.compress(data, &mut out, FlushCompress::Sync)?;
        let len = (self.0.total_out() - o) as usize;
        ensure!(
            self.0.total_in() - i == data.len() as u64 && len < out.len(),
            "oversized CSTP deflate record"
        );
        out.truncate(len);
        self.1 = adler(self.1, data);
        out.extend(self.1.to_be_bytes());
        Ok(out)
    }
}
pub struct Decoder(Decompress, u32);
impl Decoder {
    pub fn new() -> Self {
        Self(Decompress::new_with_window_bits(false, 12), 1)
    }
    pub fn decode(&mut self, data: &[u8], mtu: usize) -> Result<Vec<u8>> {
        ensure!(
            data.len() > 4 && mtu <= 65535,
            "invalid CSTP deflate record"
        );
        let (input, checksum) = data.split_at(data.len() - 4);
        let mut out = vec![0; mtu + 1];
        let (i, o) = (self.0.total_in(), self.0.total_out());
        let status = self.0.decompress(input, &mut out, FlushDecompress::Sync)?;
        let len = (self.0.total_out() - o) as usize;
        ensure!(
            status == Status::Ok
                && self.0.total_in() - i == input.len() as u64
                && len <= mtu
                && len >= 20,
            "invalid CSTP expansion"
        );
        out.truncate(len);
        let expected = match out[0] >> 4 {
            4 => u16::from_be_bytes([out[2], out[3]]) as usize,
            6 => 40 + u16::from_be_bytes([out[4], out[5]]) as usize,
            _ => 0,
        };
        self.1 = adler(self.1, &out);
        ensure!(
            expected == len && self.1.to_be_bytes() == checksum,
            "bad CSTP length or checksum"
        );
        Ok(out)
    }
}
#[test]
fn bounded_stream() {
    let mut e = Encoder::new();
    let mut d = Decoder::new();
    let mut ip = vec![0u8; 1400];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&1400u16.to_be_bytes());
    for i in 0..4 {
        ip[100] = i;
        let packet = e.encode(&ip).unwrap();
        assert_eq!(d.decode(&packet, 1400).unwrap(), ip);
    }
    let mut packet = Encoder::new().encode(&ip).unwrap();
    assert!(Decoder::new().decode(&packet, 512).is_err());
    *packet.last_mut().unwrap() ^= 1;
    assert!(Decoder::new().decode(&packet, 1400).is_err());
}
