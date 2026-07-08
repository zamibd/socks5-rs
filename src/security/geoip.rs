//! Thin wrapper over a MaxMind GeoLite2 Country database for Geo-IP filtering.

use std::net::IpAddr;
use std::path::Path;

use maxminddb::geoip2;

use crate::error::{Error, Result};

/// A memory-mapped GeoIP country database.
pub struct GeoIp {
    reader: maxminddb::Reader<Vec<u8>>,
}

impl GeoIp {
    /// Open a `.mmdb` file.
    pub fn open(path: impl AsRef<Path>) -> Result<GeoIp> {
        let reader = maxminddb::Reader::open_readfile(path.as_ref())
            .map_err(|e| Error::Config(format!("failed to open GeoIP db: {e}")))?;
        Ok(GeoIp { reader })
    }

    /// Look up the ISO country code for an IP, if present.
    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        // maxminddb 0.29 returns a lazy `LookupResult`; decode into the model.
        // `.country` is now a struct and `iso_code` is the optional field.
        let record: geoip2::Country = self.reader.lookup(ip).ok()?.decode().ok()??;
        record.country.iso_code.map(|s| s.to_string())
    }
}
