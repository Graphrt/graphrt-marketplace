//! The scanner's engine: reads the archive, runs ClamAV and YARA, matches advisories and builds the record.
//! Compiled into the container image only (`engine` feature).

pub mod archive;
pub mod clam;
pub mod feeds;
pub mod handler;
pub mod pipeline;
pub mod yara;

#[cfg(test)]
pub(crate) mod testing {
    /// The EICAR test file, built from pieces so no file of the repository holds the whole string.
    pub fn eicar() -> Vec<u8> {
        [
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}",
            "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!",
            "$H+H*",
        ]
        .concat()
        .into_bytes()
    }
}
