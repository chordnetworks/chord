//! Linux TUN interface, exposed as a `NetworkInterface`.
//!
//! A TUN device is a virtual network card whose "cable" is a file descriptor
//! held by this process. Packets the kernel routes to the device arrive on the
//! descriptor as raw IP packets; anything written to the descriptor is
//! treated by the kernel as having arrived from the network.
//!
//! The device is made persistent, so it outlives this process: when the
//! connector restarts, the kernel keeps the device and the routes into it,
//! and the new process attaches to the same device instead of making one.
//! While no process holds it, whatever the kernel routes into it is dropped
//! and nothing is exposed; a short restart costs a pause, not "no route".
//! Removing it for good is `uninstall`'s job.
//!
//! Only this module knows about `/dev/net/tun`, ioctls, and file descriptors.
//! It is Linux-only; on other platforms the type exists so the crate compiles
//! but creation fails at runtime.

use chord_common::{INTERFACE_MTU, IpPacket, NetworkInterface, OverlayAddress, TransportError};

/// How to create and address the interface.
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub address: OverlayAddress,
    pub mtu: usize,
}

impl TunConfig {
    pub fn new(name: impl Into<String>, address: OverlayAddress) -> Self {
        Self {
            name: name.into(),
            address,
            mtu: INTERFACE_MTU,
        }
    }
}

/// An open TUN device with its address assigned and link up. Dropping this
/// closes the descriptor but leaves the device, which is persistent.
#[derive(Debug)]
pub struct TunInterface {
    config: TunConfig,
    #[cfg(target_os = "linux")]
    device: linux::TunDevice,
}

impl TunInterface {
    /// Creates the device, or attaches to the one an earlier run left, gives
    /// it the overlay address and no other, and brings the link up. Requires
    /// `CAP_NET_ADMIN` (in practice, root).
    #[cfg(target_os = "linux")]
    pub async fn create(
        config: TunConfig,
        netlink: &crate::netlink::Netlink,
    ) -> Result<Self, TransportError> {
        let reused = linux::exists(&config.name);
        let device = linux::TunDevice::open(&config.name)?;
        let mtu = u32::try_from(config.mtu).unwrap_or(u32::MAX);

        // A device left by a connector enrolled under another identity has
        // another address; it is taken over, never shared.
        netlink
            .keep_only_address(device.index(), device.name(), config.address)
            .await?;
        netlink
            .set_mtu_and_up(device.index(), device.name(), mtu)
            .await?;
        tracing::info!(interface = device.name(), address = %config.address, mtu, reused, "interface up");

        Ok(Self { config, device })
    }

    #[cfg(not(target_os = "linux"))]
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "stands in for the Linux version, which awaits, with the same signature"
    )]
    pub async fn create(config: TunConfig) -> Result<Self, TransportError> {
        let _ = config;
        Err(TransportError::UnsupportedPlatform("TUN interface"))
    }

    /// The name the kernel actually gave the interface, which may differ
    /// from the requested one if that contained a `%d` template.
    pub fn name(&self) -> &str {
        #[cfg(target_os = "linux")]
        {
            self.device.name()
        }
        #[cfg(not(target_os = "linux"))]
        {
            &self.config.name
        }
    }

    /// The kernel's index for the interface, used when installing routes.
    #[cfg(target_os = "linux")]
    pub fn index(&self) -> u32 {
        self.device.index()
    }

    pub fn config(&self) -> &TunConfig {
        &self.config
    }
}

impl NetworkInterface for TunInterface {
    #[cfg(target_os = "linux")]
    async fn read_packet(&mut self) -> Result<IpPacket, TransportError> {
        loop {
            let bytes = self.device.read().await?;
            match IpPacket::parse(bytes) {
                Ok(packet) => return Ok(packet),
                // IPv6 router solicitations and similar are normal on a fresh
                // interface; the overlay is IPv4-only so they are dropped.
                Err(error) => tracing::debug!(%error, "dropped packet from interface"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn write_packet(&mut self, packet: &IpPacket) -> Result<(), TransportError> {
        self.device.write(packet.as_bytes()).await
    }

    #[cfg(not(target_os = "linux"))]
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "stands in for the Linux version, which awaits, with the same signature"
    )]
    async fn read_packet(&mut self) -> Result<IpPacket, TransportError> {
        Err(TransportError::UnsupportedPlatform("TUN interface"))
    }

    #[cfg(not(target_os = "linux"))]
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "stands in for the Linux version, which awaits, with the same signature"
    )]
    async fn write_packet(&mut self, packet: &IpPacket) -> Result<(), TransportError> {
        let _ = packet;
        Err(TransportError::UnsupportedPlatform("TUN interface"))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    //! The raw device: opening `/dev/net/tun`, the `TUNSETIFF` and
    //! `TUNSETPERSIST` ioctls, and non-blocking reads and writes through
    //! tokio's `AsyncFd`.

    use std::ffi::CStr;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    use bytes::{Bytes, BytesMut};
    use chord_common::{MAX_PACKET_SIZE, TransportError};
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    const TUN_DEVICE_PATH: &str = "/dev/net/tun";

    /// Mirror of the kernel's `struct ifreq` with only the fields
    /// `TUNSETIFF` uses. The kernel expects exactly 40 bytes.
    #[repr(C)]
    struct InterfaceRequest {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        _padding: [u8; 22],
    }

    #[derive(Debug)]
    pub struct TunDevice {
        fd: AsyncFd<File>,
        name: String,
        index: u32,
    }

    impl TunDevice {
        pub fn open(requested_name: &str) -> Result<Self, TransportError> {
            let configure = |reason: String| TransportError::Configure {
                action: format!("create TUN interface {requested_name}"),
                reason,
            };

            if requested_name.len() >= libc::IFNAMSIZ {
                return Err(configure(format!(
                    "name longer than {} characters",
                    libc::IFNAMSIZ - 1
                )));
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(TUN_DEVICE_PATH)
                .map_err(|error| configure(format!("cannot open {TUN_DEVICE_PATH}: {error}")))?;

            #[expect(
                clippy::cast_possible_truncation,
                reason = "IFF_TUN | IFF_NO_PI is 0x1001, which fits the ifreq's short"
            )]
            let mut request = InterfaceRequest {
                name: [0; libc::IFNAMSIZ],
                // IFF_NO_PI: hand us bare IP packets with no 4-byte prefix.
                flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
                _padding: [0; 22],
            };
            // `c_char` is signed on x86_64 and unsigned on arm64; taking the
            // byte as it is, rather than casting, is right on both.
            for (slot, byte) in request.name.iter_mut().zip(requested_name.bytes()) {
                *slot = libc::c_char::from_ne_bytes([byte]);
            }

            // SAFETY: `request` is a correctly sized, initialised ifreq and
            // `file` is an open descriptor for the TUN clone device, which is
            // what TUNSETIFF expects. The kernel writes the final name back
            // into `request.name` within its bounds.
            #[allow(unsafe_code)]
            let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) };
            if result < 0 {
                return Err(configure(format!(
                    "TUNSETIFF failed: {}",
                    io::Error::last_os_error()
                )));
            }

            // Persistent: the device stays when this descriptor closes, so a
            // restarted connector finds it, routes and all. Opening a name
            // that already exists above attached to it rather than failing.
            // SAFETY: `file` is the descriptor TUNSETIFF just bound to a
            // device; TUNSETPERSIST takes a plain integer argument.
            #[allow(unsafe_code)]
            let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETPERSIST, 1) };
            if result < 0 {
                return Err(configure(format!(
                    "TUNSETPERSIST failed: {}",
                    io::Error::last_os_error()
                )));
            }

            // SAFETY: the kernel NUL-terminates the name within IFNAMSIZ.
            #[allow(unsafe_code)]
            let name = unsafe { CStr::from_ptr(request.name.as_ptr()) }
                .to_string_lossy()
                .into_owned();

            let index = interface_index(&name).map_err(|error| configure(error.to_string()))?;
            let fd = AsyncFd::with_interest(file, Interest::READABLE | Interest::WRITABLE)
                .map_err(|error| {
                    configure(format!("cannot register descriptor with tokio: {error}"))
                })?;

            Ok(Self { fd, name, index })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub fn index(&self) -> u32 {
            self.index
        }

        /// Reads one packet. The kernel delivers exactly one packet per
        /// read, truncating anything larger than the buffer, so the buffer
        /// is sized above the interface MTU.
        pub async fn read(&self) -> Result<Bytes, TransportError> {
            let mut buffer = BytesMut::zeroed(MAX_PACKET_SIZE + 64);
            loop {
                let mut guard = self
                    .fd
                    .readable()
                    .await
                    .map_err(TransportError::Interface)?;
                let outcome = guard.try_io(|fd| {
                    // SAFETY: the buffer is valid for writes of its full
                    // length for the duration of the call.
                    #[allow(unsafe_code)]
                    let read = unsafe {
                        libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len())
                    };
                    // A negative count, -1, is the call failing.
                    usize::try_from(read).map_err(|_| io::Error::last_os_error())
                });
                match outcome {
                    Ok(Ok(len)) => {
                        buffer.truncate(len);
                        return Ok(buffer.freeze());
                    }
                    Ok(Err(error)) => return Err(TransportError::Interface(error)),
                    // Not readable after all: wait to be told again.
                    Err(_would_block) => {}
                }
            }
        }

        /// Writes one packet. Partial writes do not happen on TUN devices:
        /// the kernel accepts or rejects a packet whole.
        pub async fn write(&self, packet: &[u8]) -> Result<(), TransportError> {
            loop {
                let mut guard = self
                    .fd
                    .writable()
                    .await
                    .map_err(TransportError::Interface)?;
                let outcome = guard.try_io(|fd| {
                    // SAFETY: `packet` is valid for reads of its length.
                    #[allow(unsafe_code)]
                    let written = unsafe {
                        libc::write(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len())
                    };
                    if written < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                });
                match outcome {
                    Ok(result) => return result.map_err(TransportError::Interface),
                    // Not writable after all: wait to be told again.
                    Err(_would_block) => {}
                }
            }
        }
    }

    /// Whether an interface of this name is already there, such as the
    /// device an earlier run of the connector left.
    pub fn exists(name: &str) -> bool {
        interface_index(name).is_ok()
    }

    fn interface_index(name: &str) -> io::Result<u32> {
        let c_name = std::ffi::CString::new(name)
            .map_err(|_| io::Error::other("interface name contains NUL"))?;
        // SAFETY: `c_name` is a valid NUL-terminated string.
        #[allow(unsafe_code)]
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if index == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(index)
        }
    }
}
